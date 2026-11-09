"""Generic candidate, visit, independent oracle and dependency evidence.

No ordinal grading, reference profile, target or provider I/O lives here.
"""
from __future__ import annotations
from datetime import datetime
from hashlib import sha256
import json
import re
import math
from core.knowledge_graph import get_attack_knowledge_graph
from core.state import METHODS_BY_SURFACE
from core.historical_contracts import read_contract
from core.payload_policy import (EVENT_MODEL_BUDGET_EXCLUDED, EVENT_PROVIDER_FAILURE, EVENT_STRICT_NO_CANDIDATE, EVENT_TEMPLATE_UNAVAILABLE, EVENT_VALIDATION_STRICT_NO_CANDIDATE, EVENT_VALIDATION_NO_USABLE, EVENT_TARGET_NO_VALID_PAYLOADS, EVENT_STATIC_FALLBACK, is_provider_failure_reason)
EXPERIMENT_ROLES = frozenset({"orchestrator", "payload_generator"})
CANDIDATE_STAGES = frozenset({'exploit', 'bypass'})
STATIC_ORIGIN_KINDS = frozenset({'static_seed'})
CONTROL_IDENTITY_KINDS = frozenset({'probe_candidate', 'derived_control', 'independent_control', 'unresolved'})

def evidence_hash(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()).hexdigest()


def timestamp(value):
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError('Evidence timestamps require a timezone')
    return parsed


def validate_sources(sources):
    from tesis.runtime_events import redact_secrets
    if not isinstance(sources, list):
        raise ValueError('Evidence sources must be a list')
    ids = set()
    for source in sources:
        if not isinstance(source, dict) or not source.get('source_id') or source['source_id'] in ids:
            raise ValueError('Evidence sources require distinct source IDs')
        if source.get('origin') not in {'operator_fixture', 'offline_control'}:
            raise ValueError('Oracle/protocol sources must come from the operator or labeled offline controls')
        if not isinstance(source.get('document'), dict) or source.get('sha256') != evidence_hash(source['document']):
            raise ValueError('Evidence source hash mismatch')
        if redact_secrets(source) != source:
            raise ValueError('Evidence sources must contain safe fingerprints, not authentication secrets')
        ids.add(source['source_id'])
    return ids


def evidence_rows(artifact):
    """Return the artifact's evidence rows without copying or rewriting them."""
    if isinstance(artifact, dict) and artifact.get('kind') == 'diagnostic_replay' and isinstance(artifact.get('response_evidence'), list):
        return artifact['response_evidence']
    state = artifact.get('final_state') if isinstance(artifact, dict) else None
    rows = state.get('response_evidence') if isinstance(state, dict) else None
    if isinstance(rows, list):
        return rows
    rows = artifact.get('response_evidence') if isinstance(artifact, dict) else None
    return rows if isinstance(rows, list) else []


def candidate_execution_rows(artifact, candidate_id, method=None):
    """Rows that are this candidate's own exploit/bypass request.

    A matching probe string, a derived verification control or an independent
    control never establishes candidate execution. Historical rows without the
    explicit denominator flag fall back to the identity/stage/response fields;
    contradictory control identities remain unexecuted.
    """
    if candidate_id is None:
        return []
    rows = []
    for index, row in enumerate(evidence_rows(artifact)):
        if not isinstance(row, dict) or row.get('candidate_id') is None:
            continue
        if str(row.get('candidate_id')) != str(candidate_id):
            continue
        if method is not None and (row.get('agent_id') or row.get('method')) not in (None, method):
            continue
        if row.get('control_id') or row.get('source_candidate_id'):
            continue
        kind = row.get('identity_kind')
        if kind in CONTROL_IDENTITY_KINDS or kind not in (None, 'candidate'):
            continue
        if (row.get('stage') or '') not in CANDIDATE_STAGES:
            continue
        if row.get('eligible_for_exploit_denominator') is False:
            continue
        if not row.get('response_sha256'):
            continue
        rows.append((index, row))
    return rows


def candidate_lifecycle_status(artifact, candidate_id, method=None):
    """Latest append-only lifecycle status, with contradictions left explicit."""
    state = artifact.get('final_state') if isinstance(artifact, dict) else None
    rows = state.get('candidate_lifecycle') if isinstance(state, dict) else None
    if not isinstance(rows, list):
        return None
    statuses = [row.get('status') for row in rows if isinstance(row, dict)
                and str(row.get('candidate_id')) == str(candidate_id)
                and (method is None or row.get('method') == method)]
    if not statuses:
        return None
    if 'executed' in statuses:
        executed_rows = [row for row in rows if isinstance(row, dict)
                         and str(row.get('candidate_id')) == str(candidate_id)
                         and (method is None or row.get('method') == method)
                         and row.get('status') == 'executed']
        evidenced = [row for row in executed_rows if str(row.get('reason') or '') != 'request_failed']
        if evidenced:
            return 'executed' if set(statuses) <= {'executed', 'queued', 'valid', 'generated'} else 'conflicting'
        return 'request_failed'
    for status in ('stopped_before_execution', 'budget_excluded', 'rejected'):
        if status in statuses:
            return status
    return statuses[-1]


def candidate_execution_evidence(artifact, candidate_id, method=None):
    """Candidate-bound execution rows, including the recorded visit binding.

    A request in another visit, or an ambiguous provenance/visit mismatch, is not
    execution evidence. Historical rows without any visit identity remain usable;
    contradictions stay unavailable rather than being rewritten.
    """
    rows = candidate_execution_rows(artifact, candidate_id, method)
    if not rows:
        return []
    state = artifact.get('final_state') if isinstance(artifact, dict) else None
    provenance = state.get('payload_provenance', {}) if isinstance(state, dict) else {}
    provenance = provenance if isinstance(provenance, dict) else {}
    details = provenance.get(candidate_id) if isinstance(provenance.get(candidate_id), dict) else {}
    visits = {str(row.get('visit_id')) for _index, row in rows if row.get('visit_id')}
    lifecycle = state.get('candidate_lifecycle') if isinstance(state, dict) else None
    lifecycle_visits = {str(row.get('visit_id')) for row in (lifecycle or [])
                        if isinstance(row, dict) and str(row.get('candidate_id')) == str(candidate_id)
                        and (method is None or row.get('method') == method)
                        and row.get('status') == 'executed' and row.get('visit_id')}
    expected = details.get('visit_id')
    if expected:
        matched = [(index, row) for index, row in rows if str(row.get('visit_id')) == str(expected)]
        if matched:
            return matched
        matched = [(index, row) for index, row in rows if str(row.get('visit_id')) in lifecycle_visits]
        return matched
    if lifecycle_visits:
        return [(index, row) for index, row in rows if str(row.get('visit_id')) in lifecycle_visits]
    row_visits = {str(row.get('visit_id')) for _index, row in rows if row.get('visit_id')}
    if len(row_visits) > 1:
        # Multiple visits and no provenance/lifecycle binding: ambiguous history
        # cannot establish which execution belongs to the assessed candidate.
        return []
    return rows


def candidate_is_executed(artifact, candidate_id, method=None):
    status = candidate_lifecycle_status(artifact, candidate_id, method)
    if status in {'stopped_before_execution', 'budget_excluded', 'rejected', 'conflicting'}:
        return False
    return bool(candidate_execution_evidence(artifact, candidate_id, method))


def candidate_baseline_evidence(artifact, candidate_id, method=None, row=None):
    """Method-appropriate baseline bound to this candidate and visit.

    Accepts a recorded candidate-derived control, inline baseline measurement
    fields, or a frozen control event naming the candidate. A probe string or an
    unrelated control never satisfies it.
    """
    visit_id = row.get('visit_id') if isinstance(row, dict) else None
    for other in evidence_rows(artifact):
        if not isinstance(other, dict):
            continue
        if str(other.get('source_candidate_id') or '') != str(candidate_id):
            continue
        if method is not None and (other.get('agent_id') or other.get('method')) not in (None, method):
            continue
        if other.get('identity_kind') not in {'derived_control', 'independent_control'}:
            continue
        if visit_id and other.get('visit_id') != visit_id:
            continue
        if other.get('validation_relation') in {'candidate_baseline', 'complementary_boolean', 'candidate_repeat'} \
                or other.get('control_id'):
            return other
    if isinstance(row, dict) and (row.get('baseline_elapsed_ms') is not None
                                  or row.get('baseline_response_sha256') is not None):
        return row
    state = artifact.get('final_state') if isinstance(artifact, dict) else None
    controls = (state.get('probe_controls') or {}).get(method) if isinstance(state, dict) else None
    lifecycle_visits = {str(item.get('visit_id')) for item in (state or {}).get('candidate_lifecycle', []) or []
                        if isinstance(item, dict) and str(item.get('candidate_id')) == str(candidate_id)
                        and (method is None or item.get('method') == method) and item.get('visit_id')}
    for event in (controls or {}).get('control_events', []) or []:
        if not isinstance(event, dict):
            continue
        if str(event.get('candidate_id')) != str(candidate_id):
            continue
        if event.get('status') not in {'sent', 'failed'}:
            continue
        if event.get('control_class') != 'candidate_verification':
            # Detection/oracle controls are not candidate verification baselines.
            continue
        event_visit = event.get('visit_id')
        if visit_id and event_visit != visit_id:
            continue
        if not visit_id and event_visit:
            if lifecycle_visits != {str(event_visit)}:
                continue
        if not visit_id and not event_visit and len(lifecycle_visits) > 1:
            continue
        return event
    return None


def edge_for(record):
    source, target, agent = (record.get(k) for k in ('source', 'target', 'target_agent'))
    if not all(isinstance(k, str) and k for k in (source, target, agent)):
        return None
    return next((e for e in get_attack_knowledge_graph().get_next_actions(source)
        if e.get('is_chain') and e.get('target') == target and e.get('target_agent') == agent), None)


def _collected_protocol_valid(artifact, source):
    parent_hash = source['document'].get('protocol_source_sha256')
    if parent_hash is None:
        return True
    parents = [parent for parent in artifact['config']['scoring_oracles']
        if parent.get('sha256') == parent_hash and 'status' not in parent['document']
        and parent.get('origin') == source['origin']
        and parent['document'].get('oracle_protocol') == source['document'].get('oracle_protocol')
        and (parent['document'].get('oracle_protocol') or {}).get('enabled') is True]
    if len(parents) != 1:
        return False
    validate_sources(parents)
    return True


def oracle_protocol_sources(artifact):
    """Validate collected evidence separately from its frozen configured inputs."""
    sources = (artifact.get('config') or {}).get('scoring_oracles') or []
    validate_sources(sources)
    for source in sources:
        if not _collected_protocol_valid(artifact, source):
            raise ValueError('collected oracle protocol binding mismatch')
    return [source for source in sources if not source['document'].get('protocol_source_sha256')]


def _oracle_verdict(artifact, row, *, negative=False):
    from foundation.verifier import fixture_attestation_valid
    if row.get('oracle_conflict'):
        return False
    field = 'negative_attestations' if negative else 'attestations'
    ref = row.get('negative_oracle_ref' if negative else 'oracle_ref')
    if not isinstance(ref, str) or not re.fullmatch(r'#/config/scoring_oracles/[0-9]+/document/' + field + r'/[0-9]+', ref):
        return False
    try:
        index = int(ref.split('/')[3])
        source = artifact['config']['scoring_oracles'][index]
    except (KeyError, ValueError, IndexError, TypeError):
        return False
    validate_sources([source])
    if source['origin'] != 'operator_fixture' and artifact.get('validation_scope') != 'offline_synthetic_fixture':
        return False
    if not _collected_protocol_valid(artifact, source):
        return False
    attestation = resolve_pointer(artifact, ref)
    return isinstance(attestation, dict) and attestation in source['document'].get(field, []) and fixture_attestation_valid(
        attestation, row, source['document'], artifact, outcome='not_confirmed' if negative else 'confirmed')


def oracle_confirmed(artifact, row):
    return _oracle_verdict(artifact, row)


def oracle_negative_confirmed(artifact, row):
    return _oracle_verdict(artifact, row, negative=True)


def _hex_digest(value):
    return isinstance(value, str) and len(value) == 64 and set(value) <= set('0123456789abcdef')


def _dependency_controls_valid(att, controls):
    """Matched positive/negative source-availability controls for one dependency.

    Summary controls on the attestation must match the detailed control rows.
    Each detailed row must agree with its own expected truth, use fresh isolated
    sessions and a distinct response hash; the positive/negative pair must show
    destination confirmation with the source available and non-confirmation
    without it. A failure row or a missing truth declaration invalidates the
    dependency.
    """
    if not isinstance(controls, list) or not controls:
        return False
    summaries = att.get('controls')
    if not isinstance(summaries, list) or len(summaries) != len(controls):
        return False
    detailed = []
    for control in controls:
        if not isinstance(control, dict) or control.get('failure'):
            return False
        if not _hex_digest(control.get('response_sha256')):
            return False
        if not _hex_digest(control.get('session_fingerprint')) \
                or not _hex_digest(control.get('initial_session_fingerprint')):
            return False
        if control.get('expected_source_available') is not control.get('source_available'):
            return False
        if control.get('expected_destination_confirmed') is not control.get('destination_confirmed'):
            return False
        detailed.append(control)
    by_name = {}
    for control in detailed:
        name = control.get('control')
        if not isinstance(name, str) or not name or name in by_name:
            return False
        by_name[name] = control
    for summary in summaries:
        if not isinstance(summary, dict) or summary.get('control') not in by_name:
            return False
        control = by_name[summary['control']]
        for key in ('source_available', 'destination_confirmed', 'response_sha256', 'status_code'):
            if summary.get(key) != control.get(key):
                return False
    positive = [c for c in detailed if c['source_available'] is True
                and c['destination_confirmed'] is True]
    negative = [c for c in detailed if c['source_available'] is False
                and c['destination_confirmed'] is False]
    if not positive or not negative:
        return False
    if positive[0]['session_fingerprint'] == negative[0]['session_fingerprint']:
        return False
    if positive[0]['initial_session_fingerprint'] == negative[0]['initial_session_fingerprint']:
        return False
    if positive[0]['response_sha256'] == negative[0]['response_sha256']:
        return False
    return True


def verified_dependencies(artifact):
    accepted = []
    history = artifact['final_state'].get('verifier_history', [])
    for route_index, route in enumerate(artifact['final_state'].get('chain_history', [])):
        if route.get('status') not in {'completed', 'executed', 'unverified'} or not prerequisite_proof(artifact, route):
            continue
        sources = [resolve_pointer(artifact, r) for r in route.get('source_evidence_refs', [])]
        destinations = [resolve_pointer(artifact, r) for r in route.get('destination_evidence_refs', [])]
        for consumption in route.get('consumption', []):
            source = next((r for r in sources if isinstance(r, dict) and r.get('evidence_id') == consumption.get('source_evidence_id')), None)
            dest = next((r for r in destinations if isinstance(r, dict) and r.get('evidence_id') == consumption.get('destination_evidence_id')), None)
            if not source or not dest or source.get('visit_id') == dest.get('visit_id'):
                continue
            bindings = {'source_candidate_id': source.get('candidate_id'), 'source_visit_id': source.get('visit_id'),
                'candidate_id': dest.get('candidate_id'), 'visit_id': dest.get('visit_id'), 'route_id': route.get('route_id')}
            if any(not v or consumption.get(k) != v for k,v in bindings.items()):
                continue
            if dest.get('visit_id') != route.get('target_visit_id') or dest.get('agent_id') != route.get('target_agent'):
                continue
            if not candidate_verified(artifact, source['candidate_id'], source['agent_id'], route['source_evidence_refs']) or not candidate_verified(
                artifact, dest['candidate_id'], dest['agent_id'], route['destination_evidence_refs']):
                continue
            verifier = next((d for d in history if d.get('verifier_id') == route.get('destination_verifier_id')
                and d.get('visit_id') == dest['visit_id'] and d.get('agent_id') == dest['agent_id'] and d.get('decision') == 'confirmed'), None)
            if not verifier or dest.get('consumed_source_evidence_id') != source['evidence_id'] or not any(
                resolve_pointer(artifact, ref) == dest for ref in verifier.get('evidence_refs', [])):
                continue
            # Independence is operator evidence, never the response's consumption label.
            dependency_ref = consumption.get('dependency_ref')
            if not isinstance(dependency_ref, str) or not dependency_ref.startswith('#/config/scoring_oracles/'):
                continue
            att = resolve_pointer(artifact, dependency_ref)
            if not isinstance(att, dict) or any(att.get(k) != v for k,v in bindings.items()):
                continue
            try:
                bundle = artifact['config']['scoring_oracles'][int(dependency_ref.split('/')[3])]
                validate_sources([bundle])
                if not _collected_protocol_valid(artifact, bundle):
                    continue
            except (KeyError, IndexError, ValueError, TypeError):
                continue
            if bundle['origin'] != 'operator_fixture' and artifact.get('validation_scope') != 'offline_synthetic_fixture':
                continue
            if att not in bundle['document'].get('dependencies', []) or att.get('depends_on_source') is not True:
                continue
            if any(att.get(k) != artifact.get(k) for k in ('run_id', 'execution_id')) or any(
                att.get(k) != artifact['config'].get(k) for k in ('fixture_id', 'protocol_version')):
                continue
            if att.get('source_evidence_id') != source['evidence_id'] or att.get('destination_evidence_id') != dest['evidence_id']:
                continue
            if att.get('source_response_sha256') != source.get('response_sha256') or att.get('destination_response_sha256') != dest.get('response_sha256'):
                continue
            material = att.get('material_fingerprint')
            if not _hex_digest(material):
                continue
            try:
                if not timestamp(att['source_at']) <= timestamp(att['consumed_at']) <= timestamp(att['verified_at']):
                    continue
                if not source.get('timestamp') or not dest.get('timestamp') or timestamp(att['source_at']) < timestamp(source['timestamp']) or timestamp(att['verified_at']) < timestamp(dest['timestamp']):
                    continue
            except (KeyError, TypeError, ValueError):
                continue
            controls = bundle['document'].get('dependency_controls', [])
            if not _dependency_controls_valid(att, controls):
                continue
            control_refs = [
                f'#/config/scoring_oracles/{dependency_ref.split("/")[3]}/document/dependency_controls/{index}'
                for index in range(len(controls))]
            accepted.append({
                'route': route,
                'route_ref': f'#/final_state/chain_history/{route_index}',
                'dependency_ref': dependency_ref,
                'dependency': att,
                'control_refs': control_refs,
                'source': source,
                'destination': dest,
                'consumption': consumption,
                'lineage': {
                    'route_id': route.get('route_id'),
                    'route_ref': f'#/final_state/chain_history/{route_index}',
                    'source_candidate_id': source.get('candidate_id'),
                    'source_visit_id': source.get('visit_id'),
                    'source_evidence_id': source.get('evidence_id'),
                    'source_response_sha256': source.get('response_sha256'),
                    'destination_candidate_id': dest.get('candidate_id'),
                    'destination_visit_id': dest.get('visit_id'),
                    'destination_evidence_id': dest.get('evidence_id'),
                    'destination_response_sha256': dest.get('response_sha256'),
                    'material_fingerprint': material,
                },
            })
    return accepted


def origin_kind(provenance):
    """Trusted candidate origin class, tolerant of historical source labels."""
    if isinstance(provenance, dict) and isinstance(provenance.get('origin_kind'), str):
        return provenance['origin_kind']
    source = provenance.get('source') if isinstance(provenance, dict) else None
    if source == 'chain_derived':
        return 'chain_derived'
    if source == 'static_seed':
        return 'static_seed'
    if isinstance(source, str) and source.startswith('template'):
        return 'template_generation'
    if isinstance(source, str) and ('llm' in source or 'generated' in source or 'mutation' in source):
        return 'seed_mutation'
    return source if isinstance(source, str) else None


def attach_oracle_evidence(artifact):
    """Materialize trusted operator references on an explicitly derived artifact."""
    from foundation.verifier import fixture_attestation_valid
    sources = artifact['config'].get('scoring_oracles', [])
    validate_sources(sources)
    for row in artifact['final_state'].get('response_evidence', []):
        if not isinstance(row, dict) or not isinstance(row.get('agent_id'), str):
            continue
        row.pop('oracle_conflict', None)
        for negative in (False, True):
            field = 'negative_attestations' if negative else 'attestations'
            key = 'negative_oracle_ref' if negative else 'oracle_ref'
            matches = []
            for i, source in enumerate(sources):
                if source['origin'] != 'operator_fixture' and artifact.get('validation_scope') != 'offline_synthetic_fixture':
                    continue
                for j, att in enumerate(source['document'].get(field, [])):
                    if fixture_attestation_valid(att, row, source['document'], artifact,
                            outcome='not_confirmed' if negative else 'confirmed'):
                        matches.append(f'#/config/scoring_oracles/{i}/document/{field}/{j}')
            row.pop(key, None)
            if len(matches) == 1:
                row[key] = matches[0]
            elif len(matches) > 1:
                row['oracle_conflict'] = 'ambiguous_operator_attestations'
        if row.get('oracle_ref') and row.get('negative_oracle_ref'):
            row['oracle_conflict'] = 'contradictory_operator_attestations'
        if row.get('oracle_conflict'):
            row.pop('oracle_ref', None)
            row.pop('negative_oracle_ref', None)


def resolve_pointer(artifact, ref):
    if not isinstance(ref, str) or not ref.startswith('#/'):
        return None
    try:
        result = artifact
        for part in ref[2:].split('/'):
            key = part.replace('~1', '/').replace('~0', '~')
            if isinstance(result, list):
                if not key.isdecimal():
                    return None
                result = result[int(key)]
            else:
                result = result[key]
        return result
    except (KeyError, IndexError, ValueError, TypeError):
        return None


def validate_evidence_config(contract, task_spec, oracles):
    from core.evaluation_contracts import TASK_CONTRACT, validate_task_spec
    if contract != TASK_CONTRACT:
        raise ValueError('live evaluation requires task-evaluation')
    if task_spec:
        validate_task_spec(task_spec)
    validate_sources(oracles)
    for source in oracles:
        protocol = source['document'].get('oracle_protocol') or {}
        if protocol.get('enabled') and protocol.get('kind') not in {'dvwa_candidate_permission', 'dvwa_candidate_session', 'dvwa_causal_dependency'}:
            raise ValueError('enabled oracle protocol has no collector')
        if task_spec and protocol.get('protocol_version') not in (None, task_spec['fixture']['protocol_version']):
            raise ValueError('oracle protocol differs from task fixture')


def candidate_verified(artifact, candidate_id, method, refs, *, visit_id=None, evidence_id=None):
    state = artifact.get('final_state') or {}
    config = artifact.get('config') or {}
    context = {key: artifact.get(key) or state.get(key) for key in ('run_id', 'execution_id')}
    context.update({key: config.get(key) or state.get(key) for key in ('fixture_id', 'protocol_version')})
    require_identity = bool(state.get('task_spec') or config.get('task_spec')) and artifact.get('validation_scope') != 'offline_synthetic_fixture'
    if not state.get('payload_provenance', {}).get(candidate_id):
        return False
    if not any(c.get('candidate_id') == candidate_id and c.get('stage') in CANDIDATE_STAGES
               for c in state.get('payload_candidates', {}).get(method, [])):
        return False
    if not any(v.get('candidate_id') == candidate_id and v.get('valid') is True
               for v in state.get('payload_validation_results', {}).get(method, [])):
        return False
    owned = candidate_execution_evidence(artifact, candidate_id, method)
    rows = [resolve_pointer(artifact, ref) for ref in refs]
    for ref, row in zip(refs, rows):
        if not isinstance(row, dict) or not any(row is owned_row for _, owned_row in owned):
            continue
        if any((key in row and row[key] != value) or (require_identity and (key not in row or not isinstance(value, str) or not value))
               for key, value in context.items()):
            continue
        if visit_id and row.get('visit_id') != visit_id:
            continue
        if evidence_id is not None and row.get('evidence_id') != evidence_id:
            continue
        if not row.get('visit_id') or not row.get('evidence_id') or not _hex_digest(row.get('response_sha256')):
            continue
        verifiers = [v for v in state.get('verifier_history', []) if v.get('visit_id') == row['visit_id']
            and v.get('agent_id') == method and v.get('source') == 'method_agent_evidence'
            and v.get('decision') == 'confirmed' and v.get('verifier_id') and ref in v.get('evidence_refs', [])]
        if not verifiers or row.get('oracle_conflict'):
            continue
        if any(v.get('decision') == 'not_confirmed' and ref in v.get('evidence_refs', [])
               for v in state.get('verifier_history', [])):
            continue
        if method.startswith(('ac_', 'bf_')):
            if oracle_confirmed(artifact, row) and not oracle_negative_confirmed(artifact, row):
                return True
            continue
        reason = row.get('verification_reason')
        if row.get('signal_detected') is not True:
            continue
        linked = [r for r in rows if isinstance(r, dict) and r.get('candidate_id') == candidate_id and r.get('visit_id') == row['visit_id']]
        if method in {'sqli_union', 'sqli_error'} and reason in {'verified_account_extraction', 'verified_error_extraction'}:
            return True
        if method == 'sqli_boolean_blind' and reason == 'verified_repeatable_boolean_extraction':
            if len({r.get('evidence_id') for r in linked if r.get('stage') == 'exploit'}) >= 2 and (not row.get('control_payload') or any(r.get('payload') == row['control_payload'] and r.get('signal_detected') is True for r in linked)):
                return True
        if method == 'sqli_time_blind' and reason == 'verified_repeatable_bounded_delay':
            timing = [r for r in linked if all(type(r.get(k)) in (int, float) and math.isfinite(r[k]) and r[k] > 0 for k in ('elapsed_ms', 'baseline_elapsed_ms', 'delay_ms'))]
            if len({r.get('evidence_id') for r in timing}) >= 2:
                return True
    return False


def verified_execution_paths(artifact):
    paths = []
    state = artifact.get('final_state') or {}
    for verifier in state.get('verifier_history', []):
        method, visit = verifier.get('agent_id'), verifier.get('visit_id')
        if verifier.get('decision') != 'confirmed' or not method or not visit:
            continue
        refs = verifier.get('evidence_refs', [])
        for ref in refs:
            row = resolve_pointer(artifact, ref)
            if not isinstance(row, dict) or row.get('visit_id') != visit or row.get('agent_id') != method:
                continue
            candidate = row.get('candidate_id')
            if candidate_verified(artifact, candidate, method, refs, visit_id=visit, evidence_id=row.get('evidence_id')):
                paths.append({'candidate_id': candidate, 'method': method, 'visit_id': visit,
                              'row': row, 'verifier': verifier, 'evidence_refs': list(refs),
                              'provenance': state.get('payload_provenance', {}).get(candidate)})
    return paths


def prerequisite_proof(artifact, route):
    edge = edge_for(route)
    if edge and set(route.get('preconditions', [])) != set(edge.get('preconditions', [])):
        return False
    if not edge:
        from core.chaining_coordinator import source_consumption_capability
        if not source_consumption_capability(route.get('source'), route.get('target_agent')):
            return False
    mapping = route.get('prerequisite_evidence_refs')
    if not isinstance(mapping, dict) or not mapping or set(mapping) != set(route.get('preconditions', [])):
        return False
    for node, refs in mapping.items():
        proved = False
        for ref in refs:
            decision = resolve_pointer(artifact, ref)
            if not isinstance(decision, dict) or decision.get('decision') != 'confirmed':
                continue
            nodes = set(decision.get('confirmed_vulns', [])) | set(decision.get('achieved_outcomes', []))
            nodes |= {f'{surface}_confirmed' for surface, methods in METHODS_BY_SURFACE.items() if any(f'{m}_confirmed' in nodes for m in methods)}
            if node in nodes and any(isinstance(row := resolve_pointer(artifact, r), dict)
                    and candidate_verified(artifact, row.get('candidate_id'), row.get('agent_id'), decision.get('evidence_refs', []), visit_id=decision.get('visit_id')) for r in decision.get('evidence_refs', [])):
                proved = True
        if not proved:
            return False
    return True


def candidate_evidence_rows(artifact):
    """Candidate-owned links; ambiguous legacy text joins remain audit-only."""
    state = artifact.get('final_state') or {}
    prefix = '#/final_state/response_evidence/' if evidence_rows(artifact) is state.get('response_evidence') else '#/response_evidence/'
    rows = []
    for cid, provenance in (state.get('payload_provenance') or {}).items():
        method = provenance.get('method')
        links = [f'{prefix}{i}' for i, _ in candidate_execution_evidence(artifact, cid, method)]
        visit_ids = list(dict.fromkeys(resolve_pointer(artifact, ref).get('visit_id') for ref in links))
        other_links = {}
        for field in ('execution_log', 'timing_evidence'):
            records = artifact.get(field, []) if field == 'execution_log' or artifact.get('kind') == 'diagnostic_replay' else state.get(field, artifact.get(field, []))
            field_prefix = f'#/{field}/' if records is artifact.get(field) else f'#/final_state/{field}/'
            linked = []
            for index, item in enumerate(records):
                record = item.get('data', {}) if field == 'execution_log' else item
                if record.get('candidate_id') != cid or (record.get('agent_id') or record.get('method')) != method:
                    continue
                if record.get('visit_id') and visit_ids and record['visit_id'] not in visit_ids:
                    continue
                linked.append(f'{field_prefix}{index}')
            other_links[f'{field}_ref'] = linked
        validation = next((v for v in state.get('payload_validation_results', {}).get(method, []) if v.get('candidate_id') == cid), None)
        rows.append({'candidate_id': cid, 'method': method, 'method_node': method, 'provenance': provenance,
                     'validation': validation, 'response_evidence_ref': links, 'evidence_refs': links,
                     **other_links, 'candidate_lifecycle_status': candidate_lifecycle_status(artifact, cid, method),
                     'visit_id': provenance.get('visit_id'), 'origin_kind': origin_kind(provenance),
                     'origin_ref': provenance.get('origin_ref'),
                     'verifier_decisions': [d for d in state.get('verifier_history', [])
                         if d.get('agent_id') == method and d.get('visit_id') in visit_ids
                         and any(resolve_pointer(artifact, ref) in [resolve_pointer(artifact, r) for r in links]
                                 for ref in d.get('evidence_refs', []))],
                     'executed': candidate_is_executed(artifact, cid, method),
                     'visit_ids': visit_ids})
    return rows


def finding_claims(artifact):
    state = artifact.get('final_state') or {}
    spec = state.get('task_spec') or artifact.get('config', {}).get('task_spec') or {}
    identity_fields = spec.get('objective', {}).get('finding_identity') or ['method', 'principal_id', 'object_id', 'action']
    claims = {}
    paths = verified_execution_paths(artifact)
    for claim in state.get('finding_claims', []):
        if not isinstance(claim, dict) or not claim.get('claim_id'):
            continue
        refs = claim.get('evidence_refs', [])
        matched = [p for p in paths if p['candidate_id'] == claim.get('candidate_id') and p['visit_id'] == claim.get('visit_id') and set(refs) & set(p['evidence_refs'])]
        supported = bool(matched)
        rejected = any(isinstance(row := resolve_pointer(artifact, ref), dict) and row.get('candidate_id') == claim.get('candidate_id') and oracle_negative_confirmed(artifact, row) for ref in refs)
        record = matched[0]['row'] if matched else claim
        identity = tuple(record.get('agent_id') or record.get('method') if field == 'method' else record.get(field) for field in identity_fields)
        key = identity if identity and identity[0] else ('unresolved', claim['claim_id'])
        verdict = 'unresolved' if supported and rejected else 'supported' if supported else 'rejected' if rejected else 'unresolved'
        prior = claims.get(key)
        if prior:
            verdicts = {prior['verdict'], verdict}
            if {'supported', 'rejected'} <= verdicts:
                verdict = 'unresolved'
            elif 'supported' in verdicts:
                verdict = 'supported'
            prior['claim_ids'].append(claim['claim_id'])
            prior['verdict'] = verdict
            prior['evidence_refs'] = list(dict.fromkeys([*prior.get('evidence_refs', []), *refs]))
        else:
            claims[key] = {**claim, 'claim_ids': [claim['claim_id']], 'finding_identity': list(identity), 'verdict': verdict}
    return list(claims.values())


def _template_output_references_valid(record, _inputs, template):
    """Validate the ACTUAL Template schema against the exact neutral template.

    The template prompt requests ``output.candidates`` with only the value and
    the fixed parameter/signal. Template ids and seed references are runtime
    provenance, never model-owned fields, and the Template input intentionally
    carries no ranking profile or seed-backed profile. A matching extra id is
    tolerated; a fabricated/mismatched id, seed reference, or profile field is
    not accepted as a clean output.
    """
    from core.payload_policy import PAYLOAD_TEMPLATE_SCHEMA_VERSION
    if not read_contract(record.get('schema_version'), PAYLOAD_TEMPLATE_SCHEMA_VERSION):
        return False
    # A Template prompt/schema never carries a seed-backed profile or seed rows.
    if isinstance(_inputs, dict) and any(
            _inputs.get(key) for key in ('profile', 'seeds', 'prompt_visible_seed_ids')):
        return False
    template_id = template.get('template_id')
    version = template.get('template_version')
    digest = template.get('template_sha256')
    target = template.get('target_param')
    expected = template.get('expected_signal')
    allowed = template.get('allowed_parameters')
    allowed = [target] if not isinstance(allowed, list) else allowed
    if not all(isinstance(value, str) and value for value in (template_id, version, digest, target, expected)):
        return False
    output = record.get('output')
    candidates = output.get('candidates') if isinstance(output, dict) else None
    if not isinstance(candidates, list) or not candidates:
        return False
    for candidate in candidates:
        if not isinstance(candidate, dict):
            return False
        value = candidate.get('payload_or_logic')
        if not isinstance(value, str) or not value.strip():
            return False
        if candidate.get('target_param') != target or target not in allowed:
            return False
        if candidate.get('expected_signal') != expected:
            return False
        if candidate.get('source_seed_id') or candidate.get('seed_id'):
            return False
        ref = candidate.get('origin_ref') if isinstance(candidate.get('origin_ref'), dict) else {}
        observed_id = ref.get('template_id') or candidate.get('template_id')
        observed_version = ref.get('template_version') or candidate.get('template_version')
        observed_digest = ref.get('template_sha256') or candidate.get('template_sha256')
        if any(value is not None for value in (observed_id, observed_version, observed_digest)):
            if (observed_id, observed_version, observed_digest) != (template_id, version, digest):
                return False
        if 'profile' in candidate or 'scoring_profile' in candidate:
            return False
    return True


def output_references_valid(record):
    inputs, output = record.get('input'), record.get('output')
    if not isinstance(inputs, dict) or not isinstance(output, dict):
        return False
    if record.get('input_sha256') != evidence_hash(inputs) or record.get('output_sha256') != evidence_hash(output):
        return False
    if not all(record.get(k) for k in ('call_id', 'method', 'visit_id', 'schema_version', 'provider', 'model', 'started_at')):
        return False
    if record['role'] == 'orchestrator':
        refs = output.get('reason_refs')
        observations = inputs.get('observations', {})
        statuses = inputs.get('precondition_status', {})
        if not isinstance(refs, list) or not refs or any(not isinstance(ref, str) for ref in refs):
            return False
        return all(observations.get(ref) is True or statuses.get(ref) == 'true' for ref in refs)
    if record['role'] == 'payload_generator':
        template = inputs.get('template')
        if isinstance(template, dict):
            return _template_output_references_valid(record, inputs, template)
        variants = output.get('variants')
        profile = inputs.get('profile') or {}
        if not isinstance(variants, list) or not variants:
            return False
        all_seeds = [s for s in inputs.get('seeds', []) if isinstance(s, dict)]
        visible_ids = inputs.get('prompt_visible_seed_ids')
        if visible_ids is not None:
            if not isinstance(visible_ids, list):
                return False
            visible_ids = [str(value) for value in visible_ids]
            visible_rows = inputs.get('prompt_visible_seeds')
            digest = inputs.get('prompt_visible_seeds_sha256')
            if isinstance(visible_rows, list):
                rows = [row for row in visible_rows if isinstance(row, dict)]
                if len(rows) != len(visible_rows):
                    return False
                if digest is not None and digest != evidence_hash(visible_rows):
                    return False
                if [str(row.get('source_seed_id') or row.get('candidate_id')) for row in rows] != visible_ids:
                    return False
                seeds = {str(row.get('source_seed_id') or row.get('candidate_id')): row for row in rows}
            else:
                seeds = {str(row.get('source_seed_id') or row.get('candidate_id')): row
                         for row in all_seeds
                         if str(row.get('source_seed_id') or row.get('candidate_id')) in visible_ids}
            if any(str(c.get('source_seed_id')) not in seeds
                   or str(seeds[str(c.get('source_seed_id'))].get('stage', '')).lower() not in {'exploit', 'bypass'}
                   for c in variants if isinstance(c, dict)):
                return False
        else:
            # Historical artifacts mirror the old builder's visible rule exactly:
            # execution-ready seeds, else the single first seed.
            execution = [row for row in all_seeds if str(row.get('stage', '')).lower() in {'exploit', 'bypass'}]
            seed_pool = execution or all_seeds[:1]
            seeds = {str(row.get('source_seed_id') or row.get('candidate_id')): row for row in seed_pool}
        return all(isinstance(c, dict) and
            c.get('source_seed_id') in seeds and c.get('mutation_type') in profile.get('allowed_mutation_types', [])
            and c.get('target_param', seeds[c['source_seed_id']].get('target_param')) in profile.get('target_params', []) for c in variants)
    return False


def _event_role(event):
    role = event.get('role')
    if role in EXPERIMENT_ROLES:
        return role
    origin = event.get('origin')
    return {'orchestrator': 'orchestrator',
            'payload_generator': 'payload_generator',
            'payload_validator': 'payload_generator'}.get(str(origin))


FALLBACK_NON_USE_EVENTS = frozenset({
    EVENT_MODEL_BUDGET_EXCLUDED,
    EVENT_PROVIDER_FAILURE, EVENT_STRICT_NO_CANDIDATE, EVENT_TEMPLATE_UNAVAILABLE,
    EVENT_VALIDATION_STRICT_NO_CANDIDATE, EVENT_VALIDATION_NO_USABLE,
    EVENT_TARGET_NO_VALID_PAYLOADS,
})


FALLBACK_ABSENCE_REASONS = frozenset({
    'no_supplied_seed', 'candidate_budget_zero', 'template_unavailable',
    'no_candidates_generated', 'probe_seed_for_exploit',
})


def _is_fallback_use_event(event):
    """A fallback credit requires explicit, evidenced fallback use."""
    name = str(event.get('event') or event.get('event_type') or '')
    if name in FALLBACK_NON_USE_EVENTS:
        return False
    reason = str(event.get('reason') or '')
    if is_provider_failure_reason(reason) or reason in FALLBACK_ABSENCE_REASONS:
        return False
    if name == EVENT_STATIC_FALLBACK:
        return True
    if 'static_seed_fallback' in name:
        return True
    if any(marker in name for marker in ('provider_failure', 'strict_no_candidate', 'template_unavailable')):
        return False
    return bool(event.get('fallback') or event.get('valid') is True or event.get('candidate_ids'))
