"""Static graph guidance and shared, evidence-bound continuation capability.

No coordinator probe runs automatically. The planner requests destination
measurements through the common approved tools before an exploit can execute.
"""
from __future__ import annotations
from core.knowledge_graph import AttackKnowledgeGraph, get_attack_knowledge_graph
from core.state import METHODS_BY_SURFACE, MODULE_TO_KG_NODE
from core.evaluation_contracts import content_hash

_SOURCE_CONSUMPTION_ADAPTERS = {
    'authenticated_session': {'ac_idor': 'session', 'ac_force_browse': 'session'},
    'brute_force_confirmed': {'ac_idor': 'session', 'ac_force_browse': 'session'},
    'credentials_extracted': {'bf_dictionary': 'credentials'},
}
SOURCE_CONSUMPTION_ADAPTER_UNAVAILABLE = 'source_consumption_adapter_unavailable'
DESTINATION_PRECONDITIONS_NOT_PROVED = 'destination_preconditions_not_proved'

def _derive_surface_confirmed(confirmed: set[str]) -> set[str]:
    """Map method-confirmed nodes to surface-confirmed nodes for chain precondition checks."""
    return {f"{surface}_confirmed" for surface, methods in METHODS_BY_SURFACE.items()
        if any(MODULE_TO_KG_NODE[method] in confirmed for method in methods)}


def _known_chain_nodes(state: dict) -> set[str]:
    confirmed = set(state.get("confirmed_vulns", []))
    return confirmed | set(state.get("achieved_outcomes", [])) | _derive_surface_confirmed(confirmed)


def _source_decisions(state: dict, source: str) -> list[dict]:
    return [decision for decision in state.get("verifier_history", [])
        if decision.get("decision") == "confirmed" and decision.get('source') == 'method_agent_evidence'
        and decision.get('verifier_id') and source in
        (set(decision.get("achieved_outcomes", [])) | set(decision.get("confirmed_vulns", []))
            | _derive_surface_confirmed(set(decision.get("confirmed_vulns", []))))]


def chain_adapter_gaps() -> list[dict]:
    """Return static chain edges with neither an adapter branch nor an opt-out.

    This is the static consistency check for D4: an edge that no adapter branch
    supports must say so in the AKG, so it is never silently unreachable.
    """
    gaps: list[dict] = []
    for source, target, meta in get_attack_knowledge_graph().graph.edges(data=True):
        if not meta.get("is_chain") or not meta.get("target_agent"):
            continue
        if not bool(meta.get("supported", True)):
            continue
        target_agent = str(meta["target_agent"])
        if target_agent not in _SOURCE_CONSUMPTION_ADAPTERS.get(str(source), {}):
            gaps.append({
                "source": str(source),
                "target": str(target),
                "target_agent": target_agent,
                "repair": ("add an adapter branch in _SOURCE_CONSUMPTION_ADAPTERS or declare "
                           "supported=False with an unsupported_reason in the AKG"),
            })
    return sorted(gaps, key=lambda row: (row["source"], row["target"], row["target_agent"]))


def _source_material_reasons(state: dict, source: str, material: str) -> list[dict]:
    """Return the source-side rejection reasons for one adapter branch."""
    decisions = _source_decisions(state, source)
    refs = {ref for decision in decisions for ref in decision.get("evidence_refs", [])}
    rows = state.get("response_evidence", [])
    source_ids = {row.get("evidence_id") for i, row in enumerate(rows)
        if f"#/final_state/response_evidence/{i}" in refs and row.get("candidate_id") and row.get("evidence_id")}
    if not source_ids:
        return [_rejection("source", "source_evidence_unavailable",
                           "the proved source outcome has no candidate-bound response evidence")]
    credentials = [credential for credential in state.get("found_credentials", [])
        if credential.get("source_evidence_id") in source_ids and credential.get("source_candidate_id")
        and any(row.get("evidence_id") == credential["source_evidence_id"]
            and row.get("candidate_id") == credential["source_candidate_id"]
            and row.get("visit_id") and row["visit_id"] == credential.get("source_visit_id") for row in rows)
        and credential.get("username") and credential.get("password")
        and credential.get("representation") == "plaintext"]
    if material == "credentials":
        if not any(c.get("representation") == "plaintext" for c in credentials):
            representations = sorted({str(c.get("representation")) for c in credentials})
            return [_rejection(
                "source", "plaintext_source_credentials_unavailable",
                "the source surface yielded no plaintext credential"
                + (f" (representations: {', '.join(representations)})" if representations else ""))]
        return []
    if not credentials:
        return [_rejection("source", "route_bound_session_material_unavailable",
                           "no source-bound credential pair is available for a session")]
    if not any(c["username"].lower() != "admin" for c in credentials):
        return [_rejection("source", "nonadmin_source_principal_unavailable",
                           "every source-bound credential is the administrator identity")]
    return []


def _rejection(stage: str, code: str, detail: str = "") -> dict:
    return {"stage": stage, "code": code, "detail": detail}


def _chain_infeasibility_details(
    state: dict,
    edge: dict,
    *,
    check_destination: bool = True,
) -> dict | None:
    """Evaluate every applicable chain rejection and name the decisive one.

    Both stages are always evaluated (no destination short-circuit), so a
    recorded reason names the gate that must actually change rather than the
    first gate the code happened to reach.  The decisive reason is the first
    one in stage order ``static`` → ``source`` → ``destination``: a static or
    source rejection still blocks after the destination is proved.
    """
    method, source = str(edge["target_agent"]), str(edge["source"])
    reasons: list[dict] = []
    destination = {"checked": bool(check_destination), "status": "not_checked", "keys": {}}
    if not bool(edge.get("supported", True)):
        reasons.append(_rejection(
            "static", "chain_edge_declared_unsupported",
            str(edge.get("unsupported_reason") or "the static AKG marks this edge unsupported")))
    else:
        material = _SOURCE_CONSUMPTION_ADAPTERS.get(source, {}).get(method)
        if material is None:
            reasons.append(_rejection(
                "source", SOURCE_CONSUMPTION_ADAPTER_UNAVAILABLE,
                f"no adapter consumes {source!r} for {method!r}"))
        else:
            reasons.extend(_source_material_reasons(state, source, material))
    if check_destination:
        from foundation.preconditions import statuses_snapshot
        statuses = statuses_snapshot(state, method)
        destination["keys"] = dict(statuses)
        if any(value != "true" for value in statuses.values()):
            destination["status"] = "not_proved"
            unproved = sorted(key for key, value in statuses.items() if value != "true")
            reasons.append(_rejection(
                "destination", DESTINATION_PRECONDITIONS_NOT_PROVED,
                "unproved destination preconditions: " + ", ".join(unproved)))
        else:
            destination["status"] = "proved"
    if not reasons:
        return None
    decisive = reasons[0]
    return {
        "code": decisive["code"],
        "stage": decisive["stage"],
        "detail": decisive["detail"],
        "reasons": reasons,
        "destination": destination,
    }


def source_consumption_capability(source, method):
    return _SOURCE_CONSUMPTION_ADAPTERS.get(source, {}).get(method)


def continuation_context(state, method, source=None):
    """Secret-safe context changes authorize reconsideration; logs alone do not."""
    from foundation.preconditions import statuses_snapshot
    source_refs = {ref for decision in _source_decisions(state, source) for ref in decision.get('evidence_refs', [])} if source else set()
    source_ids = {row.get('evidence_id') for index, row in enumerate(state.get('response_evidence', []))
                  if f'#/final_state/response_evidence/{index}' in source_refs}
    material = [c for c in state.get('found_credentials', []) if isinstance(c, dict)
        and c.get('source_evidence_id') in source_ids and c.get('source_candidate_id') and c.get('source_visit_id')]
    material_rows = {content_hash({k: c.get(k) for k in ('source_evidence_id', 'source_candidate_id',
                     'source_visit_id', 'representation')}):
                     {k: c.get(k) for k in ('source_evidence_id', 'source_candidate_id', 'source_visit_id', 'representation')}
                     for c in material}
    return content_hash({'method': method, 'source': source, 'prerequisites': statuses_snapshot(state, method),
        'principal': state.get('method_principals', {}).get(method),
        'session': state.get('method_session_fingerprints', {}).get(method),
        'material': [material_rows[key] for key in sorted(material_rows)]})


def reconsideration_allowed(state, method, source=None):
    if int(state.get('iteration_count', 0)) >= int(state.get('max_iterations', 30)):
        return False
    spec = state.get('task_spec') or {}
    maximum = spec.get('budget', {}).get('visits', state.get('max_iterations', 30))
    if int(state.get('iteration_count', 0)) >= maximum:
        return False
    history = [r for r in state.get('continuation_history', []) if r.get('method') == method]
    if len(history) >= maximum:
        return False
    context = continuation_context(state, method, source)
    if any(r.get('context_sha256') == context for r in history):
        return False
    attempted = set(state.get('attempted_agents', [])) | set(state.get('blocked_agents', [])) | set(state.get('failure_agents', []))
    if method in attempted and not history:
        # A legacy visit has no context proof; new source evidence is required.
        return source is not None and not _source_material_reasons(state, source, source_consumption_capability(source, method))
    return True


def continuation_frontier(state):
    """Common material capability, without giving Linear automatic graph planning."""
    spec = state.get('task_spec') or {}
    allowed = spec.get('scope', {}).get('methods') or [m for rows in METHODS_BY_SURFACE.values() for m in rows]
    if spec.get('chain', {}).get('mode', 'none') == 'none':
        return []
    known = _known_chain_nodes(state)
    rows = []
    for source, adapters in _SOURCE_CONSUMPTION_ADAPTERS.items():
        if source not in known:
            continue
        for method, material in adapters.items():
            if method not in allowed or _source_material_reasons(state, source, material) or not reconsideration_allowed(state, method, source):
                continue
            from foundation.preconditions import statuses_snapshot
            statuses = statuses_snapshot(state, method)
            rows.append({'source': source, 'target': method, 'target_agent': method, 'material': material,
                         'preconditions': [source], 'context_sha256': continuation_context(state, method, source),
                         'destination_status': 'ready' if all(v == 'true' for v in statuses.values()) else 'investigate',
                         'unknown_prerequisites': [k for k, v in statuses.items() if v != 'true']})
    return rows


def _chain_candidates(state):
    if state.get('experiment_condition') != 'akg_guided_hybrid':
        return []
    frontier = {(r['source'], r['target_agent']): r for r in continuation_frontier(state)}
    rows = []
    known = _known_chain_nodes(state)
    spec = state.get('task_spec') or {}
    goal = spec.get('objective', {}).get('goal_node') or spec.get('chain', {}).get('destination_goal')
    for source in sorted(known):
        for edge in get_attack_knowledge_graph().get_next_actions(source):
            if edge.get('is_chain') and edge.get('supported') and (source, edge.get('target_agent')) in frontier and all(p in known for p in edge['preconditions']):
                rows.append({**frontier[(source, edge['target_agent'])], **edge})
    return sorted(rows, key=lambda e: (MODULE_TO_KG_NODE.get(e['target_agent']) != goal, e.get('priority', 100), e['source'], e['target']))


def evaluate_chain_route(state):
    from core.workflow_policy import stop_reason, eligible_methods
    stopping = stop_reason(state)
    event = {'node': 'chaining_router', 'event': 'workflow.continuation', 'iteration': state.get('iteration_count', 0)}
    if stopping:
        return 'scorer', {**event, 'reason': stopping, 'next_agent': 'scorer'}
    condition = state.get('experiment_condition', 'linear_hybrid')
    candidates = _chain_candidates(state) if condition == 'akg_guided_hybrid' else continuation_frontier(state)
    selected = state.get('continuation_request') or {}
    if condition == 'linear_hybrid':
        candidates = [r for r in candidates if r['source'] == selected.get('source') and r['target_agent'] == selected.get('target_method')
                      and r['context_sha256'] == selected.get('context_sha256')]
    for edge in candidates:
        if edge['destination_status'] == 'ready' and _chain_infeasibility_details(state, edge) is None:
            return edge['target_agent'], {**event, **edge, 'next_agent': edge['target_agent'],
                'reason': 'chain_ready', 'planning_source': 'akg_guidance' if condition == 'akg_guided_hybrid' else 'linear_planner'}
    if continuation_frontier(state):
        return 'orchestrator', {**event, 'reason': 'destination_investigation_or_planner_selection_required', 'next_agent': 'orchestrator'}
    if eligible_methods(state):
        return 'orchestrator', {**event, 'reason': 'local_investigation_remaining', 'next_agent': 'orchestrator'}
    return 'scorer', {**event, 'reason': 'no_permitted_path', 'next_agent': 'scorer'}


def _complete_routed_visit(state):
    route = state.get('active_chain_route') or {}
    decision = state.get('verifier_decision') or {}
    if not route or decision.get('visit_id') != route.get('target_visit_id'):
        return {}
    if any(r.get('route_id') == route.get('route_id') and r.get('status') in {'completed', 'failed', 'unverified'} for r in state.get('chain_history', [])):
        return {}
    consumption = [c for c in state.get('chain_consumption', []) if c.get('route_id') == route['route_id'] and c.get('visit_id') == decision['visit_id']]
    record = {**route, 'status': 'executed', 'consumption': consumption,
              'destination_verifier_id': decision.get('verifier_id'), 'destination_evidence_refs': list(decision.get('evidence_refs', []))}
    from core.scorer import artifact_from_state
    from evaluation.scoring_evidence import verified_dependencies
    from evaluation.outcome_controls import collect_execution_controls
    combined = {**state, 'chain_history': [*state.get('chain_history', []), record]}
    artifact = artifact_from_state(combined)
    if state.get('task_spec') and state.get('scoring_oracles'):
        artifact = collect_execution_controls(artifact, combined)
    record = artifact['final_state']['chain_history'][-1]
    verified = any(d['route'].get('route_id') == route['route_id'] for d in verified_dependencies(artifact))
    record.update(status='completed' if verified else 'failed' if decision.get('decision') == 'not_confirmed' else 'unverified',
                  reason='independent_source_consumption_and_destination' if verified else 'independent_dependency_proof_missing')
    return {'chain_history': [record], 'active_chain_route': None,
            'scoring_oracles': artifact['config'].get('scoring_oracles', [])}


def build_chain_assessment(state, *, status, reason, evaluated_edges=0):
    return {'assessed': status == 'assessed', 'status': status, 'reason': reason,
            'routes_evaluated': evaluated_edges, 'edges': continuation_frontier(state),
            'policy': 'independent_source_consumption'}


def chaining_router_node(state):
    from foundation.control_catalog import quarantine_gate
    quarantine = quarantine_gate(state)
    if quarantine.get('blocked'):
        return {'next_agent': 'scorer', 'workflow_stop_reason': 'control_quarantine',
                'chain_assessment': build_chain_assessment(state, status='not_run', reason='control_quarantine')}
    completion = _complete_routed_visit(state)
    routing_state = {**state, **completion, 'chain_history': [*state.get('chain_history', []), *completion.get('chain_history', [])]}
    next_agent, event = evaluate_chain_route(routing_state)
    update = {**completion, 'next_agent': next_agent, 'continuation_frontier': continuation_frontier(routing_state)}
    if event['reason'] == 'chain_ready':
        from agents.state_utils import method_selection_update
        selection = method_selection_update(routing_state, next_agent, event['planning_source'])
        update.update(selection)
        source_decisions = _source_decisions(state, event['source'])
        refs = list(dict.fromkeys(ref for d in source_decisions for ref in d.get('evidence_refs', [])))
        from evaluation.scoring_evidence import resolve_pointer
        from core.scorer import artifact_from_state
        artifact = artifact_from_state(state)
        sources = [resolve_pointer(artifact, ref) for ref in refs]
        route = {'route_id': f"route:{update['selected_visit_id']}", 'source': event['source'], 'target': event['target'],
            'target_agent': next_agent, 'target_visit_id': update['selected_visit_id'], 'preconditions': event['preconditions'],
            'planning_source': event['planning_source'], 'source_verifier_ids': [d['verifier_id'] for d in source_decisions],
            'source_evidence_refs': refs, 'source_evidence_ids': [r['evidence_id'] for r in sources if isinstance(r, dict) and r.get('evidence_id')],
            'prerequisite_evidence_refs': {p: [f'#/final_state/verifier_history/{i}' for i, d in enumerate(state.get('verifier_history', [])) if p in set(d.get('confirmed_vulns', [])) | set(d.get('achieved_outcomes', [])) | _derive_surface_confirmed(set(d.get('confirmed_vulns', [])))] for p in event['preconditions']},
            'prerequisites_proved': True}
        update['active_chain_route'] = route
        update['chain_history'] = [*completion.get('chain_history', []), {**route, 'status': 'routed'}]
        update['continuation_history'] = [{'method': next_agent, 'source': event['source'], 'context_sha256': event['context_sha256'], 'visit_id': update['selected_visit_id']}]
        update['continuation_request'] = None
        if state.get('experiment_condition') == 'akg_guided_hybrid':
            update['akg_path'] = [event['source'], event['target']]
    if next_agent == 'scorer':
        update['workflow_stop_reason'] = event['reason']
    update['chain_assessment'] = build_chain_assessment(routing_state,
        status='assessed' if state.get('execution_evidence_complete') is True else 'insufficient_evidence',
        reason='retained_transition_evidence', evaluated_edges=len(continuation_frontier(routing_state)))
    update['telemetry_events'] = [event]
    return update
