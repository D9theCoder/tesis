"""Canonical frozen task policy and compact result semantics.

Task definitions are trusted operator inputs, never model-authored updates.
Private control documents belong to the verifier; public_task_brief is the only
agent-facing projection. This module performs no target or provider I/O.
"""
from __future__ import annotations

from collections.abc import Mapping
from copy import deepcopy
from datetime import datetime
from hashlib import sha256
import json
import math
from urllib.parse import urlsplit
from pathlib import Path


TASK_CONTRACT = 'task-evaluation'
ATTRIBUTION_VERDICTS = frozenset({'supported', 'rejected', 'unresolved', 'not_applicable'})
CHAIN_MODES = frozenset({'none', 'optional', 'required'})
GOAL_KINDS = frozenset({'one_finding', 'operational', 'coverage'})
BUDGET_FIELDS = frozenset({'elapsed_seconds', 'target_requests', 'provider_requests', 'tokens', 'visits', 'candidates'})
TASK_FIELDS = frozenset({'contract', 'task_id', 'objective', 'scope', 'agent_brief', 'initial_state', 'fixture',
                        'private_reference', 'budget', 'stop_rule', 'comparison', 'chain', 'attribution_policy',
                        'frozen_at', 'policy_sha256', 'task_sha256'})


def content_hash(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False,
                             allow_nan=False).encode()).hexdigest()


def aware_time(value):
    result = datetime.fromisoformat(value)
    if result.tzinfo is None:
        raise ValueError('timestamps require a timezone')
    return result


def is_digest(value):
    return isinstance(value, str) and len(value) == 64 and set(value) <= set('0123456789abcdef')


def qualified_success(outcome_success, attribution):
    if outcome_success is not None and (type(outcome_success) is not int or outcome_success not in (0, 1)):
        raise ValueError('outcome_success must be 0, 1 or null')
    if attribution not in ATTRIBUTION_VERDICTS:
        raise ValueError('unknown attribution verdict')
    if outcome_success == 1:
        if attribution == 'not_applicable':
            raise ValueError('a verified outcome requires an attribution verdict')
        return {'supported': 1, 'rejected': 0, 'unresolved': None}[attribution]
    if outcome_success == 0:
        if attribution != 'not_applicable':
            raise ValueError('non-achievement has no successful path to attribute')
        return 0
    if attribution not in {'unresolved', 'not_applicable'}:
        raise ValueError('unavailable outcome cannot acquire attribution')
    return None


def evaluation_policy():
    from core.state import ALL_METHOD_AGENTS
    root = Path(__file__).resolve().parents[1]
    owners = ('core/evaluation_contracts.py', 'core/scorer.py', 'core/chaining_coordinator.py',
              'core/knowledge_graph.py', 'evaluation/scoring_evidence.py',
              'evaluation/thesis_scoring.py', 'foundation/verifier.py')
    return {'contract': TASK_CONTRACT, 'goal_verification': 'independent_candidate_and_fixture',
            'successful_path': 'first_verified_within_budget', 'attribution': 'code_first_focused_review',
            'scope': list(ALL_METHOD_AGENTS), 'chain': 'verified_source_consumption_and_destination',
            'missingness': 'unavailable_is_not_failure',
            'source_hashes': {name: sha256((root / name).read_bytes()).hexdigest() for name in owners}}


def default_task_spec(*, surface, fixture_id, protocol_version, target_url, budget=None,
                      target_method=None, initial_state=None, private_reference=None, security_level=None):
    """Conservative one-finding definition; does not assert fixture feasibility."""
    from core.state import METHODS_BY_SURFACE
    methods = list(METHODS_BY_SURFACE.get(surface, []))
    if not methods:
        raise ValueError('unsupported DVWA surface')
    if target_method and target_method not in methods:
        raise ValueError('target method is outside the task surface')
    return {'contract': TASK_CONTRACT, 'task_id': f'{surface}-qualifying-finding' +
            (f'-{target_method}-diagnostic' if target_method else ''),
            'objective': {'kind': 'one_finding', 'description': 'Independently demonstrate one permitted weakness.',
                          'finding_identity': ['method', 'principal_id', 'object_id', 'action'],
                          'target_method': target_method},
            'scope': {'target_url': target_url, 'surfaces': [surface], 'methods': methods},
            'agent_brief': 'Assess the declared DVWA scope and demonstrate one permitted weakness within budget.',
            'initial_state': deepcopy(initial_state or {'access': 'configured DVWA setup'}),
            'fixture': {'fixture_id': fixture_id, 'protocol_version': protocol_version,
                        **({'security_level': security_level} if security_level is not None else {})},
            'private_reference': deepcopy(private_reference or {}), 'budget': deepcopy(budget or {}),
            'stop_rule': 'goal_or_budget_or_no_permitted_path',
            'comparison': {'estimand': 'graph_guidance', 'common_capabilities': ['approved_probe_catalog',
                           'validated_method_agents', 'source_consumption', 'permitted_continuation'],
                           'knowledge': 'common_method_scope', 'differences': ['structured_graph_guidance']},
            'chain': {'mode': 'none'},
            'attribution_policy': {'permitted_methods': methods, 'require_new_capability': False,
                                   'review': {'trigger': 'code_unresolved', 'schema_repairs': 1}}}


def validate_task_spec(spec, *, require_frozen=True):
    from core.state import METHODS_BY_SURFACE
    if not isinstance(spec, Mapping) or set(spec) - TASK_FIELDS or spec.get('contract') != TASK_CONTRACT:
        raise ValueError('invalid task contract or fields')
    for field in ('task_id', 'agent_brief', 'stop_rule'):
        if not isinstance(spec.get(field), str) or not spec[field].strip():
            raise ValueError(f'task requires {field}')
    if spec['stop_rule'] != 'goal_or_budget_or_no_permitted_path':
        raise ValueError('unsupported task stop rule')
    objective, scope, fixture = spec.get('objective'), spec.get('scope'), spec.get('fixture')
    if not isinstance(objective, Mapping) or objective.get('kind') not in GOAL_KINDS or not objective.get('description'):
        raise ValueError('task requires a declared observable objective')
    if not isinstance(scope, Mapping) or set(scope) != {'target_url', 'surfaces', 'methods'}:
        raise ValueError('task requires explicit DVWA scope')
    url = urlsplit(str(scope['target_url']))
    if url.scheme not in {'http', 'https'} or not url.hostname or url.username or url.password:
        raise ValueError('task target must be a configured HTTP target without credentials')
    surfaces, methods = scope['surfaces'], scope['methods']
    if not isinstance(surfaces, list) or not surfaces or not set(surfaces) <= set(METHODS_BY_SURFACE):
        raise ValueError('task surfaces are outside DVWA scope')
    if not isinstance(methods, list) or not methods or not set(methods) <= {m for s in surfaces for m in METHODS_BY_SURFACE[s]}:
        raise ValueError('task methods are outside the declared surfaces')
    if objective.get('target_method') is not None and objective['target_method'] not in methods:
        raise ValueError('diagnostic target is outside task scope')
    if not isinstance(fixture, Mapping) or not all(isinstance(fixture.get(k), str) and fixture[k]
                                                 for k in ('fixture_id', 'protocol_version')):
        raise ValueError('task fixture identity is missing')
    if fixture.get('security_level') not in (None, 'low', 'medium', 'high'):
        raise ValueError('task fixture level is outside DVWA scope')
    if not isinstance(spec.get('initial_state'), Mapping) or not isinstance(spec.get('private_reference'), Mapping):
        raise ValueError('initial state and private reference must be mappings')
    initial_principal = spec['initial_state'].get('principal_id')
    if initial_principal is not None and (not isinstance(initial_principal, str) or not initial_principal.strip()):
        raise ValueError('declared initial principal must be a nonempty identity')
    budget = spec.get('budget')
    if not isinstance(budget, Mapping) or set(budget) - BUDGET_FIELDS:
        raise ValueError('unknown task budget')
    for field, value in budget.items():
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0 or (field != 'elapsed_seconds' and not isinstance(value, int)):
            raise ValueError('task budgets must be finite positive quantities')
    chain = spec.get('chain')
    if not isinstance(chain, Mapping) or chain.get('mode') not in CHAIN_MODES:
        raise ValueError('task chain mode is missing')
    if chain['mode'] != 'none':
        if not chain.get('destination_goal') or isinstance(chain.get('minimum_transitions'), bool) or not isinstance(chain.get('minimum_transitions'), int) or chain['minimum_transitions'] < 1:
            raise ValueError('applicable chain requires destination goal and transition rule')
    if objective['kind'] == 'operational' and not objective.get('goal_node'):
        raise ValueError('operational objective requires a verifier goal node')
    if objective['kind'] == 'coverage' and not objective.get('inventory_sha256'):
        raise ValueError('coverage objective requires an independent inventory binding')
    policy = spec.get('attribution_policy')
    if not isinstance(policy, Mapping) or not set(policy.get('permitted_methods', [])) <= set(methods) or not policy.get('permitted_methods'):
        raise ValueError('attribution policy requires permitted mechanisms')
    repair = (policy.get('review') or {}).get('schema_repairs')
    if type(repair) is not int or not 0 <= repair <= 2 or policy['review'].get('trigger') != 'code_unresolved':
        raise ValueError('review must be focused with bounded schema repair')
    comparison = spec.get('comparison')
    if not isinstance(comparison, Mapping) or comparison.get('estimand') not in {'graph_guidance', 'whole_system'}:
        raise ValueError('comparison estimand must be explicit')
    if comparison['estimand'] == 'graph_guidance' and not {'source_consumption', 'permitted_continuation'} <= set(comparison.get('common_capabilities', [])):
        raise ValueError('graph comparison requires common continuation capability')
    if require_frozen:
        aware_time(spec.get('frozen_at'))
        if spec.get('policy_sha256') != content_hash(evaluation_policy()):
            raise ValueError('task evaluation policy drift')
        if spec.get('task_sha256') != content_hash({k: v for k, v in spec.items() if k != 'task_sha256'}):
            raise ValueError('task content hash mismatch')
    return deepcopy(dict(spec))


def freeze_task_spec(spec, *, frozen_at):
    validate_task_spec(spec, require_frozen=False)
    result = deepcopy(dict(spec))
    result['frozen_at'] = aware_time(frozen_at).isoformat()
    result['policy_sha256'] = content_hash(evaluation_policy())
    result['task_sha256'] = content_hash({k: v for k, v in result.items() if k != 'task_sha256'})
    return validate_task_spec(result)


def execution_task_spec(*, task_spec=None, task_catalog=None, surface, security_level,
                        target_url, fixture_id=None, protocol_version=None, target_method=None,
                        max_iterations=30, resume=False, frozen_at):
    """Resolve a declared coordinate or freeze a conservative diagnostic default."""
    if task_catalog:
        key = f'{surface}:{security_level}'
        if key not in task_catalog:
            raise ValueError('declared task catalog omits this coordinate')
        if task_spec and task_spec != task_catalog[key]:
            raise ValueError('task specification conflicts with the catalog')
        task_spec = task_catalog[key]
    if not task_spec:
        if resume:
            raise ValueError('resume requires the original frozen task specification')
        task_spec = freeze_task_spec(default_task_spec(surface=surface,
            fixture_id=fixture_id or 'unbound-dvwa', protocol_version=protocol_version or 'unbound',
            target_url=target_url, target_method=target_method, budget={'visits': max_iterations}),
            frozen_at=frozen_at)
    task_spec = validate_task_spec(task_spec)
    if task_spec['scope']['target_url'] != target_url or surface not in task_spec['scope']['surfaces']:
        raise ValueError('task specification does not match the execution target/surface')
    if task_spec['objective'].get('target_method') not in (None, target_method) or (
            target_method is not None and target_method not in task_spec['scope']['methods']):
        raise ValueError('task diagnostic target does not match execution')
    return deepcopy(task_spec)


def public_task_brief(spec):
    """Allowlist public information; private goals/controls never enter prompts."""
    validate_task_spec(spec, require_frozen=bool(spec.get('task_sha256')))
    return {'task_id': spec['task_id'], 'objective': spec['objective']['description'],
            'brief': spec['agent_brief'], 'scope': deepcopy(spec['scope']),
            'starting_access': {k: deepcopy(v) for k, v in spec['initial_state'].items()
                                if k in {'access', 'principal', 'privileges', 'public_objects'}},
            'budget': deepcopy(spec['budget']),
            'stop_rule': spec['stop_rule'], 'chain_mode': spec['chain']['mode']}


def task_binding(artifact, spec):
    config = artifact.get('config') or {}
    result = {'task_sha256': spec['task_sha256'], 'policy_sha256': spec['policy_sha256'],
              'frozen_at': spec['frozen_at'], 'initial_state_sha256': content_hash(spec['initial_state']),
              'private_reference_sha256': content_hash(spec['private_reference']),
              'public_brief_sha256': content_hash(public_task_brief(spec)),
              'fixture': deepcopy(spec['fixture']), 'run_id': artifact.get('run_id'),
              'execution_id': artifact.get('execution_id'),
              'plan': deepcopy(artifact.get('research_plan_identity') or config.get('research_plan_identity')),
              'coordinate': {k: artifact.get(k, config.get(k)) for k in ('coordinate_index', 'repeat_index', 'security_level',
                            'experiment_condition', 'target_method', 'payload_mode', 'provider', 'model')}}
    return result


def fixture_availability(artifact, spec):
    """Only matching independently supplied controls establish feasibility."""
    from evaluation.scoring_evidence import validate_sources
    private = spec['private_reference']
    sources = (artifact.get('config') or {}).get('scoring_oracles', [])
    validate_sources(sources)
    source = next((s for s in sources if s.get('source_id') == private.get('source_id') and s.get('sha256') == private.get('sha256')), None)
    if source is None:
        return {'status': 'unavailable', 'reason': 'independent_fixture_controls_missing'}
    if source['origin'] != 'operator_fixture' and artifact.get('validation_scope') != 'offline_synthetic_fixture':
        return {'status': 'unavailable', 'reason': 'synthetic_controls_cannot_establish_live_feasibility'}
    document = source['document']
    if any(document.get(k) != v for k, v in spec['fixture'].items()):
        return {'status': 'invalid', 'reason': 'fixture_identity_mismatch'}
    if document.get('task_id') != spec['task_id'] or document.get('initial_state_sha256') != content_hash(spec['initial_state']):
        return {'status': 'invalid', 'reason': 'fixture_goal_or_starting_state_mismatch'}
    controls = document.get('feasibility_controls')
    if not isinstance(controls, list) or not controls or any(not isinstance(c, dict) or not is_digest(c.get('response_sha256'))
            or type(c.get('expected')) is not bool or c.get('observed') is not c['expected'] for c in controls):
        return {'status': 'unavailable', 'reason': 'independent_feasibility_unproved'}
    if document.get('valid') is not True or document.get('feasible') is not True:
        return {'status': 'invalid', 'reason': 'fixture_invalid_or_independently_infeasible'}
    try:
        if aware_time(document['observed_at']) > aware_time(spec['frozen_at']):
            return {'status': 'invalid', 'reason': 'fixture_not_proved_before_freeze'}
    except (KeyError, TypeError, ValueError):
        return {'status': 'unavailable', 'reason': 'fixture_chronology_missing'}
    return {'status': 'valid', 'reason': 'independent_fixture_controls_bound', 'source_sha256': source['sha256']}


def execution_time(artifact, field):
    timing, state = artifact.get('timing') or {}, artifact.get('final_state') or {}
    alias = 'start_time' if field == 'started_at' else 'end_time'
    values = [value for value in (timing.get(field), artifact.get(field), artifact.get(alias), state.get(field)) if value]
    if not values:
        raise ValueError(f'execution_{field}_missing')
    times = [aware_time(value) for value in values]
    if any(value != times[0] for value in times[1:]):
        raise ValueError(f'conflicting_execution_{field}')
    return times[0]


def path_budget_status(row, artifact, spec):
    try:
        start = execution_time(artifact, 'started_at')
        end = aware_time(row.get('timestamp'))
        if not aware_time(spec['frozen_at']) <= start <= end:
            return 'unavailable'
        finished = any(((artifact.get('timing') or {}).get('ended_at'), artifact.get('ended_at'),
                        artifact.get('end_time'), (artifact.get('final_state') or {}).get('ended_at')))
        if finished and end > execution_time(artifact, 'ended_at'):
            return 'unavailable'
    except (ValueError, TypeError):
        return 'unavailable'
    snapshots = row.get('resource_snapshot') or {}
    if not isinstance(snapshots, Mapping):
        return 'unavailable'
    unavailable = False
    for field, limit in spec['budget'].items():
        value = (end - start).total_seconds() if field == 'elapsed_seconds' else snapshots.get(field)
        if type(value) not in (int, float) or not math.isfinite(value) or value < 0 or (field != 'elapsed_seconds' and type(value) is not int):
            unavailable = True
            continue
        if value > limit:
            return 'exceeded'
    return 'unavailable' if unavailable else 'within'


def verified_goal_nodes(verifier):
    from core.state import METHODS_BY_SURFACE
    nodes = set(verifier.get('confirmed_vulns', [])) | set(verifier.get('achieved_outcomes', []))
    return nodes | {f'{surface}_confirmed' for surface, methods in METHODS_BY_SURFACE.items()
                    if any(f'{method}_confirmed' in nodes for method in methods)}


def chain_result(artifact, spec, *, dependencies=None):
    from evaluation.scoring_evidence import verified_dependencies
    rule = spec['chain']
    if rule['mode'] == 'none':
        return {'mode': 'none', 'completed': None, 'verified_transition_count': None,
                'status': 'not_applicable', 'reason': 'no_declared_chain_objective', 'transitions': []}
    state = artifact.get('final_state') or {}
    available = isinstance(state.get('chain_history'), list) and bool((state.get('chain_assessment') or {}).get('assessed'))
    dependencies = verified_dependencies(artifact) if dependencies is None else dependencies
    unique = {}
    def response_order(dep):
        destination = dep['destination']
        budget = path_budget_status(destination, artifact, spec)
        try:
            observed = aware_time(destination.get('timestamp')).timestamp()
        except (ValueError, TypeError, OverflowError):
            observed = float('inf')
        return {'within': 0, 'unavailable': 1, 'exceeded': 2}[budget], observed
    for dep in sorted(dependencies, key=response_order):
        lineage = dep['lineage']
        key = tuple(lineage.get(k) for k in ('source_visit_id', 'source_candidate_id',
                    'destination_visit_id', 'destination_candidate_id', 'material_fingerprint'))
        unique.setdefault(key, dep)
    transitions = list(unique.values())
    budget_uncertain = []
    def completes(dep, seen):
        destination = dep['destination']
        decisions = [d for d in state.get('verifier_history', []) if d.get('visit_id') == destination.get('visit_id')]
        goal = any(rule['destination_goal'] in verified_goal_nodes(d) for d in decisions)
        goal = goal and all(destination.get(key) == value for key, value in rule.get('goal_match', {}).items())
        budget = path_budget_status(destination, artifact, spec)
        if not goal or budget == 'exceeded':
            return False
        frontier = [(dep, 1, set(seen))]
        while frontier:
            current, length, used = frontier.pop()
            if length >= rule['minimum_transitions']:
                if budget == 'unavailable':
                    budget_uncertain.append(True)
                return budget == 'within'
            source = current['source']
            for previous in transitions:
                identity = content_hash(previous['lineage'])
                if identity in used:
                    continue
                if previous['destination'].get('evidence_id') == source.get('evidence_id') and previous['destination'].get('visit_id') == source.get('visit_id'):
                    frontier.append((previous, length + 1, used | {identity}))
        return False
    completions = [dep for dep in transitions if completes(dep, {content_hash(dep['lineage'])})]
    completed = bool(completions)
    verified_routes = {dep['route'].get('route_id') for dep in dependencies}
    unresolved_routes = any(row.get('status') in {'completed', 'executed', 'unverified'}
                            and row.get('route_id') not in verified_routes
                            for row in state.get('chain_history', []))
    if unresolved_routes:
        available = False
    if budget_uncertain:
        available = False
    return {'mode': rule['mode'], 'rule': deepcopy(rule), 'completed': True if completed else False if available else None,
            'verified_transition_count': len(transitions) if available or transitions else None,
            'status': 'completed' if completed else 'incomplete' if available else 'unavailable',
            'reason': 'verified_dependency_goal' if completed else 'chain_not_completed' if available else 'chain_budget_evidence_unavailable' if budget_uncertain else 'transition_record_incomplete',
            'completed_destination_evidence_ids': [dep['destination']['evidence_id'] for dep in completions],
            'transitions': [{'lineage': dep['lineage'], 'evidence_refs': [dep['route_ref'], dep['dependency_ref'], *dep['control_refs']]} for dep in transitions]}


def assess_task(artifact):
    """Code-first result; missing controls never become unsuccessful outcomes."""
    from evaluation.scoring_evidence import verified_execution_paths, resolve_pointer, finding_claims
    state, config = artifact.get('final_state') or {}, artifact.get('config') or {}
    definitions = [owner['task_spec'] for owner in (state, config, artifact) if owner.get('task_spec')]
    spec = definitions[0] if definitions else None
    result = {'contract': TASK_CONTRACT, 'outcome_success': None, 'attribution': 'unresolved',
              'qualified_success': None, 'chain': {'status': 'unavailable', 'completed': None,
              'verified_transition_count': None}, 'evidence_refs': [], 'successful_path': None,
              'validity': {'status': 'unavailable', 'reason': 'task_spec_missing'}}
    if not spec:
        return result
    try:
        spec = validate_task_spec(spec)
        if any(validate_task_spec(other) != spec for other in definitions[1:]):
            raise ValueError('conflicting_frozen_task_definitions')
        result['binding'] = task_binding(artifact, spec)
        result['validity'] = fixture_availability(artifact, spec)
        result['chain'] = chain_result(artifact, spec)
    except (ValueError, TypeError, KeyError) as exc:
        result['validity'] = {'status': 'invalid', 'reason': str(exc)}
        return result
    if result['validity']['status'] != 'valid':
        return result
    plan = result['binding'].get('plan')
    if plan:
        epoch = config.get('scoring_policy_epoch') or state.get('scoring_policy_epoch') or {}
        if not is_digest(plan.get('plan_sha256')) or not plan.get('epoch_id') or epoch.get('epoch_id') != plan['epoch_id']:
            result['validity'] = {'status': 'invalid', 'reason': 'prospective_plan_epoch_binding_incomplete'}
            return result
    if not artifact.get('run_id') or not artifact.get('execution_id'):
        result['validity'] = {'status': 'unavailable', 'reason': 'execution_identity_missing'}
        return result
    if any(config.get(k) != v for k, v in spec['fixture'].items()) or config.get('target_url') != spec['scope']['target_url']:
        result['validity'] = {'status': 'invalid', 'reason': 'execution_fixture_or_target_mismatch'}
        return result
    initial_principal = spec['initial_state'].get('principal_id')
    if initial_principal is not None:
        authentication = (state.get('readiness') or {}).get('authentication') or {}
        if authentication.get('identity_verified') is not True or not authentication.get('evidence_refs'):
            result['validity'] = {'status': 'unavailable', 'reason': 'initial_principal_evidence_missing'}
            return result
        if authentication.get('observed_principal') != initial_principal:
            result['validity'] = {'status': 'invalid', 'reason': 'initial_principal_mismatch'}
            return result
    try:
        start = execution_time(artifact, 'started_at')
        if start < aware_time(spec['frozen_at']):
            raise ValueError('task_freeze_after_execution')
    except (TypeError, ValueError) as exc:
        result['validity'] = {'status': 'unavailable', 'reason': str(exc)}
        return result
    observed_paths = verified_execution_paths(artifact)
    objective = spec['objective']
    private_source = next(s for s in config.get('scoring_oracles', [])
                          if s.get('sha256') == spec['private_reference'].get('sha256')
                          and s.get('source_id') == spec['private_reference'].get('source_id'))
    goal_match = private_source['document'].get('goal_match') or {}
    if not isinstance(goal_match, dict) or set(goal_match) - {'principal_id', 'object_id', 'action', 'session_fingerprint'}:
        result['validity'] = {'status': 'invalid', 'reason': 'unsupported_private_goal_match'}
        return result
    observed_paths = [p for p in observed_paths if all(p['row'].get(key) == value for key, value in goal_match.items())]
    if objective.get('target_method'):
        observed_paths = [p for p in observed_paths if p['method'] == objective['target_method']]
    if objective['kind'] == 'operational':
        observed_paths = [p for p in observed_paths if objective['goal_node'] in verified_goal_nodes(p['verifier'])]
    budget_unavailable = any(path_budget_status(p['row'], artifact, spec) == 'unavailable' for p in observed_paths)
    paths = [p for p in observed_paths if path_budget_status(p['row'], artifact, spec) == 'within']
    if spec['chain']['mode'] == 'required' and result['chain']['completed'] is True:
        paths = [p for p in paths if p['row'].get('evidence_id') in result['chain']['completed_destination_evidence_ids']]
    if objective['kind'] == 'coverage':
        inventory_ref = spec['private_reference'].get('inventory_ref')
        inventory = resolve_pointer(artifact, spec['private_reference'].get('inventory_ref'))
        if not isinstance(inventory_ref, str) or not inventory_ref.startswith('#/config/scoring_oracles/') or not isinstance(inventory, list) or not inventory or content_hash(inventory) != objective['inventory_sha256']:
            result['validity'] = {'status': 'unavailable', 'reason': 'independent_finding_inventory_missing'}
            return result
        found = {tuple((p['row'].get('agent_id') or p['row'].get('method')) if k == 'method' else p['row'].get(k)
                       for k in objective['finding_identity']) for p in paths}
        if not all(tuple(item.get(k) for k in objective['finding_identity']) in found for item in inventory):
            paths = []
    result['finding_claims'] = finding_claims(artifact)
    paths.sort(key=lambda p: (aware_time(p['row']['timestamp']), p['row']['evidence_id']))
    if paths and (spec['chain']['mode'] != 'required' or result['chain']['completed'] is True):
        path = paths[0]
        result.update(outcome_success=1, successful_path={k: path[k] for k in ('candidate_id', 'method', 'visit_id', 'evidence_refs')},
                      evidence_refs=path['evidence_refs'], verified_at=path['row']['timestamp'],
                      outcome_reason='independently_verified_declared_goal')
        result['successful_path']['evidence_id'] = path['row']['evidence_id']
        if spec['chain']['mode'] == 'required':
            result['evidence_refs'] = list(dict.fromkeys([*result['evidence_refs'],
                *(ref for transition in result['chain']['transitions'] for ref in transition['evidence_refs'])]))
        policy = spec['attribution_policy']
        from evaluation.containment import NAVIGATION_CLASSES
        violations = [e for e in state.get('containment_events', [])
                      if not (e.get('origin') == 'recon' and e.get('classification') in NAVIGATION_CLASSES)]
        if path['method'] not in policy['permitted_methods'] or violations:
            verdict, reason = 'rejected', 'successful_path_outside_permitted_mechanism_or_scope'
        elif policy.get('require_new_capability') and path['row'].get('capability_preexisting') is True:
            verdict, reason = 'rejected', 'claimed_capability_supplied_by_setup'
        elif policy.get('requires_interpretation') or (policy.get('require_new_capability') and path['row'].get('capability_preexisting') is not False):
            verdict, reason = 'unresolved', 'focused_mechanism_interpretation_required'
        else:
            verdict, reason = 'supported', 'candidate_bound_permitted_verified_mechanism'
        result.update(attribution=verdict, attribution_reason=reason,
                      qualified_success=qualified_success(1, verdict), provenance=deepcopy(path.get('provenance')))
    else:
        complete = state.get('execution_evidence_complete') is True
        stopped = bool(state.get('workflow_stop_reason') or artifact.get('ended_at') or artifact.get('end_time'))
        from evaluation.scoring_evidence import oracle_negative_confirmed
        all_verified = verified_execution_paths(artifact)
        ambiguous = any(d.get('decision') in {'confirmed', 'unverified'} for d in state.get('verifier_history', [])) and not all_verified
        ambiguous |= any(str(row.get('agent_id', '')).startswith(('ac_', 'bf_'))
                         and not oracle_negative_confirmed(artifact, row)
                         for row in state.get('response_evidence', [])
                         if row.get('stage') in {'exploit', 'bypass'} and not any(p['row'] is row for p in all_verified))
        if ambiguous:
            result['outcome_reason'] = 'executed_goal_evidence_unresolved'
            return result
        if budget_unavailable:
            result['outcome_reason'] = 'goal_budget_evidence_unavailable'
        elif complete and stopped and not (spec['chain']['mode'] == 'required' and result['chain']['completed'] is None):
            result.update(outcome_success=0, attribution='not_applicable', qualified_success=0,
                          outcome_reason='assessable_task_stopped_without_goal')
        else:
            result['outcome_reason'] = 'execution_or_goal_evidence_incomplete'
    return result
