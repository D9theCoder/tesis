"""Evidence-backed process and resource measurements for declared task runs.

Retained price/HTTP collectors own measurement. Outcome and attribution are read
from the canonical task result; missing evidence is never a zero measurement.
"""
from __future__ import annotations
from collections import Counter, defaultdict
from collections.abc import Mapping
from datetime import datetime
from hashlib import sha256
from pathlib import Path
import json
import math

from core.evaluation_contracts import TASK_CONTRACT
from core.scoring_contracts import RESEARCH_METRICS as METRIC_SCHEMA_VERSION, SCORING_POLICY as SCORING_POLICY_VERSION, EVENT_RATES as RATE_DEFINITION_VERSION
from llm.cache_metrics import provider_usage_quantities

EXPERIMENT_ROLES = frozenset({'orchestrator', 'payload_generator'})
SCORING_SOURCE_FILES = ('core/evaluation_contracts.py', 'core/scoring_contracts.py', 'evaluation/scoring_evidence.py', 'evaluation/research_metrics.py', 'foundation/verifier.py')
SCORING_RULE_DIGEST_DEFINITION = 'sha256(concat(per-file sha256 hexdigest for SCORING_SOURCE_FILES))'
PRICE_CATEGORY_KEYS = {'input': ('input_per_million', 'input'), 'output': ('output_per_million', 'output'), 'cache_read': ('cache_read_per_million', 'cache_read'), 'cache_write': ('cache_write_per_million', 'cache_write')}
ACCOUNTING_BASES = ('api_equivalent_estimate', 'billed', 'unspecified')
DEFAULT_ACCOUNTING_BASIS = 'unspecified'
LONG_CONTEXT_MULTIPLIERS = {'input': 'input_multiplier', 'output': 'output_multiplier', 'cache_read': 'cache_read_multiplier', 'cache_write': 'cache_write_multiplier'}
PRICE_ROUTE_FIELD = 'price_routes'
TOKEN_FIELDS = ('input', 'output', 'total', 'cache_read', 'cache_write')
def _digest(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()).hexdigest()


def _timestamp(value):
    parsed = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
    if parsed.tzinfo is None:
        raise ValueError('Schedules and run timestamps require a timezone')
    return parsed


def _price(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and value >= 0


def accounting_label(container, price_key=None):
    """Return the accounting label declared by a schedule or one price row.

    ``accounting_basis`` defaults to ``unspecified`` when absent.  A price row
    may override the schedule-level ``accounting_basis``/``billing_route``/
    ``notes`` because one schedule can mix a billed route and an API-equivalent
    estimate for an OAuth profile.  Undeclared values inherit the schedule.
    """
    label = {'accounting_basis': DEFAULT_ACCOUNTING_BASIS,
             'billing_route': None, 'notes': None}
    if not isinstance(container, dict):
        return label
    basis = container.get('accounting_basis')
    if isinstance(basis, str) and basis in ACCOUNTING_BASES:
        label['accounting_basis'] = basis
    route = container.get('billing_route')
    if isinstance(route, str) and route.strip():
        label['billing_route'] = route.strip()
    notes = container.get('notes')
    if isinstance(notes, str) and notes.strip():
        label['notes'] = notes
    prices = container.get('prices')
    if price_key is not None and isinstance(prices, dict):
        row = prices.get(price_key)
        if isinstance(row, dict):
            row_basis = row.get('accounting_basis')
            if isinstance(row_basis, str) and row_basis in ACCOUNTING_BASES:
                label['accounting_basis'] = row_basis
            row_route = row.get('billing_route')
            if isinstance(row_route, str) and row_route.strip():
                label['billing_route'] = row_route.strip()
            row_notes = row.get('notes')
            if isinstance(row_notes, str) and row_notes.strip():
                label['notes'] = row_notes
    return label


def _validate_accounting_fields(container, path):
    """Validate optional accounting label fields without requiring them."""
    basis = container.get('accounting_basis')
    if basis is not None and (not isinstance(basis, str) or basis not in ACCOUNTING_BASES):
        raise ValueError(f'{path}.accounting_basis must be one of {", ".join(ACCOUNTING_BASES)}')
    route = container.get('billing_route')
    if route is not None and (not isinstance(route, str) or not route.strip()):
        raise ValueError(f'{path}.billing_route must be a non-empty string')
    notes = container.get('notes')
    if notes is not None and not isinstance(notes, str):
        raise ValueError(f'{path}.notes must be a string')


def _validate_long_context(row, path):
    """Validate the optional documented long-context multipliers of one row."""
    long_context = row.get('long_context')
    if long_context is None:
        return
    if not isinstance(long_context, dict) or not long_context:
        raise ValueError(f'{path}.long_context must be a non-empty mapping')
    threshold = long_context.get('above_input_tokens')
    if not isinstance(threshold, int) or isinstance(threshold, bool) or threshold < 0:
        raise ValueError(f'{path}.long_context.above_input_tokens must be a non-negative integer')
    multipliers = {key: value for key, value in long_context.items() if key != 'above_input_tokens'}
    if not multipliers:
        raise ValueError(f'{path}.long_context requires at least one multiplier')
    for key, value in multipliers.items():
        if key not in LONG_CONTEXT_MULTIPLIERS.values():
            raise ValueError(f'{path}.long_context.{key} is not a supported multiplier')
        if not _price(value):
            raise ValueError(f'{path}.long_context.{key} must be a non-negative number')


def validate_token_price_schedule(schedule):
    """Validate the frozen price schedule shape without inferring any price.

    Shape is owned by tesis.config_loader: schedule_id, version, effective_at,
    currency and prices{provider/model: {input_per_million, output_per_million,
    optional cache categories}}. Prices are per million tokens.

    Optional top-level fields are never required, so existing frozen schedules
    stay valid:

    ``accounting_basis``
        ``api_equivalent_estimate``, ``billed`` or ``unspecified``.
    ``billing_route``
        Non-empty string naming the route actually charged (for example a
        subscription/OAuth profile).
    ``notes``
        Free-text provenance for the accounting label.
    ``price_routes``
        ``{runtime_route_key: price_row_key}`` explicit API-equivalent mapping.
        It must reference an existing price row; a mapped route is never priced
        from a different row.

    A price row may repeat ``accounting_basis``/``billing_route``/``notes`` to
    override the schedule label for that row, and may declare a documented
    ``long_context`` multiplier regime.  No price or modifier is inferred.
    """
    if not isinstance(schedule, dict) or not schedule:
        raise ValueError('token price schedule must be a non-empty mapping')
    for field in ('schedule_id', 'version', 'effective_at', 'currency', 'prices'):
        if schedule.get(field) in (None, ''):
            raise ValueError(f'token price schedule requires {field}')
    _timestamp(schedule['effective_at'])
    if not isinstance(schedule['currency'], str) or len(schedule['currency']) != 3:
        raise ValueError('token price schedule currency must be an ISO 4217 code')
    prices = schedule['prices']
    if not isinstance(prices, dict) or not prices:
        raise ValueError('token price schedule prices must map provider models')
    for model_key, row in prices.items():
        if not isinstance(model_key, str) or not model_key.strip():
            raise ValueError('price schedule model keys must be non-empty')
        if not isinstance(row, dict):
            raise ValueError(f'token price schedule prices.{model_key} must be a mapping')
        if not any(any(key in row for key in keys) for keys in
                   (PRICE_CATEGORY_KEYS['input'], PRICE_CATEGORY_KEYS['output'])):
            raise ValueError(f'token price schedule prices.{model_key} requires input/output prices')
        for keys in PRICE_CATEGORY_KEYS.values():
            for key in keys:
                if key in row and not _price(row[key]):
                    raise ValueError(f'token price schedule prices.{model_key}.{key} must be non-negative')
        _validate_accounting_fields(row, f'token price schedule prices.{model_key}')
        _validate_long_context(row, f'token price schedule prices.{model_key}')
    _validate_accounting_fields(schedule, 'token price schedule')
    routes = schedule.get(PRICE_ROUTE_FIELD)
    if routes is not None:
        if not isinstance(routes, dict) or not routes:
            raise ValueError(f'token price schedule {PRICE_ROUTE_FIELD} must be a non-empty mapping')
        for route_key, target in routes.items():
            if not isinstance(route_key, str) or not route_key.strip():
                raise ValueError(f'token price schedule {PRICE_ROUTE_FIELD} keys must be non-empty')
            if not isinstance(target, str) or not target.strip():
                raise ValueError(
                    f'token price schedule {PRICE_ROUTE_FIELD}.{route_key} must name a price row')
            if target not in prices:
                raise ValueError(
                    f'token price schedule {PRICE_ROUTE_FIELD}.{route_key} references unknown '
                    f'price row {target}')
    return schedule


def _normalized_price_row(row):
    normalized = {}
    for category, keys in PRICE_CATEGORY_KEYS.items():
        value = next((row[key] for key in keys if key in row), None)
        if value is not None:
            normalized[category] = value
    return normalized


def resolve_price_entry(schedule, provider, model, model_profile=None, route=None):
    """Return ``(per-million prices, resolution)`` for a provider/model call.

    ``route`` is an explicit runtime route identity (a configured profile id or
    ``provider/profile`` key).  An explicit ``price_routes`` mapping wins over a
    directly keyed row: the mapping states that the row is the accounting rate
    chosen for that route, so the billed route is never silently substituted.
    A mapped route resolves only the mapped row; it never falls back.
    """
    validate_token_price_schedule(schedule)
    routes = schedule.get(PRICE_ROUTE_FIELD) or {}
    identity = [route] if isinstance(route, str) and route.strip() else []
    identity.append(f'{provider}/{model}')
    if model_profile:
        identity.append(f'{provider}/{model_profile}')
    identity.append(model)
    for key in identity:
        if isinstance(key, str) and key in routes:
            target = routes[key]
            return _normalized_price_row(schedule['prices'][target]), {
                'price_key': target, 'matched_route': key, 'mapped': True}
    price_key = next((key for key in identity if isinstance(key, str) and key in schedule['prices']), None)
    if price_key is None:
        raise KeyError('price_schedule_model_unavailable')
    return _normalized_price_row(schedule['prices'][price_key]), {
        'price_key': price_key, 'matched_route': price_key, 'mapped': False}


def price_entry(schedule, provider, model, model_profile=None, route=None):
    """Return normalized per-million prices applicable to the provider/model."""
    return resolve_price_entry(schedule, provider, model, model_profile, route)[0]


def _price_schedule(artifact):
    """Return the run's price schedule mapping (config first, then artifact)."""
    schedule = _config(artifact).get('token_price_schedule') or artifact.get('token_price_schedule')
    return schedule if isinstance(schedule, dict) else {}


def _cost_detail(schedule, used):
    """Describe what a cost value measures, never inflating an estimate.

    ``accounting_basis`` is ``unspecified`` when nothing was declared, the one
    declared basis when every priced row agrees, and ``mixed`` when a run
    combines a billed route with an API-equivalent estimate.
    """
    schedule_label = accounting_label(schedule)
    bases = {key: label['accounting_basis'] for key, label in used.items()}
    routes = {key: label['billing_route'] for key, label in used.items() if label['billing_route']}
    distinct = sorted(set(bases.values()))
    if not distinct:
        basis = schedule_label['accounting_basis']
        billing_route = schedule_label['billing_route']
    elif len(distinct) == 1:
        basis = distinct[0]
        row_routes = {label['billing_route'] for label in used.values() if label['billing_route']}
        billing_route = row_routes.pop() if len(row_routes) == 1 else (
            schedule_label['billing_route'] if not row_routes else None)
    else:
        basis, billing_route = 'mixed', None
    detail = {'accounting_basis': basis, 'billing_route': billing_route,
              'accounting_basis_by_price_key': bases}
    if routes:
        detail['billing_route_by_price_key'] = routes
    if schedule_label['notes']:
        detail['accounting_notes'] = schedule_label['notes']
    return detail


def _long_context_prices(entry, row, totals):
    """Apply only the row's declared long-context multipliers; never infer one."""
    long_context = row.get('long_context') if isinstance(row, dict) else None
    if not isinstance(long_context, dict):
        return entry, None
    if totals['input'] <= long_context['above_input_tokens']:
        return entry, None
    quantities = {'input': totals['input'] - totals['cache_read'] - totals['cache_write'],
                  'output': totals['output'], 'cache_read': totals['cache_read'],
                  'cache_write': totals['cache_write']}
    adjusted = dict(entry)
    for category, multiplier_key in LONG_CONTEXT_MULTIPLIERS.items():
        if not quantities.get(category):
            continue
        multiplier = long_context.get(multiplier_key)
        if multiplier is None:
            # The regime triggered but the schedule never stated this category.
            return entry, f'price_modifier_unavailable:{category}'
        if category in adjusted:
            adjusted[category] = adjusted[category] * multiplier
    return adjusted, None


def _cost(artifact, calls):
    """Return ``(cost, schedule_id, reason, usage, detail)`` for the call set.

    ``detail`` always carries ``accounting_basis`` (default ``unspecified``)
    and ``billing_route`` so an API-equivalent estimate is never presented as a
    billed charge.  Cost is never a fabricated zero: an empty selection over a
    run that did record experiment calls is an attribution failure.

    Each call's recorded runtime ``route``/``model_profile`` is forwarded to
    ``resolve_price_entry``, so an explicit ``price_routes`` entry keyed by the
    configured profile wins over a directly keyed provider/model row instead of
    silently pricing the latter.
    """
    schedule = _price_schedule(artifact)
    usage = _usage_summary(calls)
    used = {}
    mapped_routes = {}
    undocumented = []

    def result(cost=None, schedule_id=None, reason=None):
        detail = _cost_detail(schedule, used)
        if mapped_routes:
            detail['price_routes_used'] = dict(mapped_routes)
        if undocumented:
            detail['undocumented_price_rows'] = sorted(set(undocumented))
        return cost, schedule_id, reason, usage, detail

    if not schedule:
        return result(reason='token_price_schedule_missing')
    try:
        validate_token_price_schedule(schedule)
    except (ValueError, TypeError) as exc:
        return result(reason=f'token_price_schedule_invalid:{exc}')
    if not usage['complete']:
        return result(reason='incomplete_token_usage')
    started = (artifact.get('timing') or {}).get('started_at')
    try:
        if started and _timestamp(schedule['effective_at']) > _timestamp(started):
            return result(reason='schedule_not_effective_at_run')
    except (ValueError, TypeError):
        return result(reason='schedule_timestamp_invalid')
    if not calls and _experiment_calls(artifact):
        return result(reason='cost_call_attribution_unavailable')
    cost = 0.0
    for call in calls:
        if call.get('cache_hit'):
            continue
        provider, model = call.get('provider'), call.get('model')
        if not isinstance(provider, str) or not isinstance(model, str):
            return result(reason='call_model_identity_unavailable')
        try:
            route = call.get('route')
            if not isinstance(route, str) or not route.strip():
                route = call.get('model_profile')
            entry, resolution = resolve_price_entry(
                schedule, provider, model, call.get('model_profile'), route=route
            )
        except KeyError:
            return result(reason='price_schedule_model_unavailable')
        label = accounting_label(schedule, resolution['price_key'])
        if resolution['mapped'] and label['accounting_basis'] != 'api_equivalent_estimate':
            # A mapped route is a proxy for the charged route; labelling it as
            # billed (or leaving it unspecified) would misreport the estimate.
            return result(reason='price_route_requires_api_equivalent_basis')
        used[resolution['price_key']] = label
        if resolution['mapped']:
            mapped_routes[resolution['matched_route']] = resolution['price_key']
        if 'accounting_basis' not in schedule and \
                'accounting_basis' not in schedule['prices'][resolution['price_key']]:
            undocumented.append(resolution['price_key'])
        if 'input' not in entry or 'output' not in entry:
            return result(reason='price_category_unavailable:input_or_output')
        totals = _usage_summary((call,))['totals']
        cache_read, cache_write = totals['cache_read'], totals['cache_write']
        uncached_input = totals['input'] - cache_read - cache_write
        if uncached_input < 0:
            return result(reason='inconsistent_usage_details')
        if cache_read and 'cache_read' not in entry:
            return result(reason='price_category_unavailable:cache_read')
        if cache_write and 'cache_write' not in entry:
            return result(reason='price_category_unavailable:cache_write')
        entry, modifier_reason = _long_context_prices(
            entry, schedule['prices'][resolution['price_key']], totals)
        if modifier_reason:
            return result(reason=modifier_reason)
        cost += (
            uncached_input * entry['input']
            + cache_read * entry.get('cache_read', 0)
            + cache_write * entry.get('cache_write', 0)
            + totals['output'] * entry['output']
        ) / 1_000_000
    return result(round(cost, 8), schedule.get('schedule_id'))


def _nonnegative_int(value):
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def _captured_physical_totals(counters):
    """Return ``(total, phase_sum, reason)`` for provably captured run totals.

    A counter proves its physical totals only when its capture receipt says
    ``complete`` or ``partial``, the run total is a valid non-negative integer,
    every phase (and, when recorded, role) bucket is a valid non-negative
    integer, and the phase buckets sum to the total. ``partial`` attribution is
    deliberately accepted: an unattributed dispatch still counts toward the
    captured total, but it never makes attribution complete. Missing, unknown,
    invalid or non-conserving counters keep the totals unavailable rather than
    guessed.
    """
    if not isinstance(counters, dict) or not counters:
        return None, None, 'http_request_counters_unavailable'
    if counters.get('resume_history_available') is False:
        return None, None, counters.get('resume_accounting_reason') or 'prior_target_accounting_unavailable'
    status = str(counters.get('capture_status') or '')
    if status not in {'complete', 'partial'}:
        # Only an actual capture receipt may prove totals. A missing/unknown
        # status is not a capture, and an explicitly unavailable one stays named.
        reason = 'http_request_capture_unavailable' if status == 'unavailable' \
            else 'http_request_capture_status_unknown'
        return None, None, reason
    total = _nonnegative_int(counters.get('total_requests'))
    if total is None:
        return None, None, 'http_counter_total_invalid'
    by_phase = counters.get('by_phase')
    if not isinstance(by_phase, dict) or not by_phase:
        return None, None, 'http_counter_phase_totals_invalid'
    buckets = [_nonnegative_int(value) for value in by_phase.values()]
    if any(value is None for value in buckets):
        return None, None, 'http_counter_phase_totals_invalid'
    phase_sum = sum(value for value in buckets if value is not None)
    if phase_sum != total:
        return None, phase_sum, 'http_counter_conservation_mismatch'
    by_role = counters.get('by_role')
    if by_role is not None and 'by_role' not in (counters.get('resume_unknown_fields') or []):
        # Missing role history stays unavailable on resume; only a complete
        # recorded split can contradict the conserved phase/run total.
        if not isinstance(by_role, dict):
            return None, phase_sum, 'http_counter_role_totals_invalid'
        if by_role:
            role_buckets = [_nonnegative_int(value) for value in by_role.values()]
            if any(value is None for value in role_buckets):
                return None, phase_sum, 'http_counter_role_totals_invalid'
            if sum(value for value in role_buckets if value is not None) != total:
                return None, phase_sum, 'http_counter_role_conservation_mismatch'
    return total, phase_sum, None


def _counter_reading(counters, key, *, missing_reason, invalid_reason, totals_available, totals_reason):
    """Read one independent physical counter only when run totals are proven."""
    if not totals_available:
        return None, totals_reason or 'http_request_counters_unavailable'
    if key in (counters.get('resume_unknown_fields') or []):
        return None, f'prior_http_counter_{key}_unavailable'
    raw = counters.get(key) if isinstance(counters, dict) else None
    value = _nonnegative_int(raw)
    if value is not None:
        return value, None
    return None, missing_reason if raw is None else invalid_reason


def _state(artifact):
    state = artifact.get('final_state')
    return state if isinstance(state, Mapping) else {}


def _config(artifact):
    config = artifact.get('config')
    return config if isinstance(config, Mapping) else {}


def _calls(artifact):
    rows = artifact.get('llm_performance', _state(artifact).get('llm_performance'))
    if not isinstance(rows, list):
        return []
    seen, calls = {}, []
    for index, row in enumerate(rows):
        if not isinstance(row, Mapping):
            calls.append({'accounting_conflict': True, 'provider_requests': None, 'provider_dispatches': 1})
            continue
        key = row.get('call_id') or ('unbound', index)
        if key not in seen:
            seen[key] = row
            calls.append(dict(row))
        elif dict(row) != dict(seen[key]):
            calls.append({'call_id': key, 'accounting_conflict': True, 'role': row.get('role'),
                          'provider': row.get('provider'), 'model': row.get('model'),
                          'provider_requests': None, 'provider_dispatches': 1})
    return calls


def _experiment_calls(artifact):
    return [row for row in _calls(artifact) if row.get('role') not in
            {'evaluator', 'ai_scorer', 'attribution_reviewer', 'reviewer'}]


def _method_calls(artifact, method):
    return [row for row in _experiment_calls(artifact) if method is None or row.get('method') == method]


def _usage_summary(rows):
    totals = {key: 0 for key in TOKEN_FIELDS}
    reported = {key: 0 for key in TOKEN_FIELDS}
    dispatched = 0
    for row in rows:
        if row.get('cache_hit'):
            continue
        dispatched += 1
        quantities = provider_usage_quantities(row.get('provider_usage') or {}, row.get('provider_usage_raw'))
        for key, value in quantities.items():
            if value is not None:
                totals[key] += value
                reported[key] += 1
    return {'totals': totals, 'reported': min(reported.values(), default=0),
            'coverage': reported, 'dispatched': dispatched,
            'complete': all(count == dispatched for count in reported.values())}


def scoring_source_hashes():
    root = Path(__file__).resolve().parents[1]
    return {name: sha256((root / name).read_bytes()).hexdigest() for name in SCORING_SOURCE_FILES}


def _rule_hash(source_hashes):
    return sha256(''.join(source_hashes[name] for name in SCORING_SOURCE_FILES).encode()).hexdigest()


def scoring_rule_hash():
    return _rule_hash(scoring_source_hashes())


def scoring_policy(artifact=None):
    hashes = scoring_source_hashes()
    return {'policy_version': SCORING_POLICY_VERSION, 'metrics_epoch': METRIC_SCHEMA_VERSION,
            'rate_definition_version': RATE_DEFINITION_VERSION, 'contract': TASK_CONTRACT,
            'scoring_rule_sha256': _rule_hash(hashes), 'digest_definition': SCORING_RULE_DIGEST_DEFINITION,
            'source_files': list(SCORING_SOURCE_FILES), 'source_hashes': hashes}


def measurement(values, *, population, unit, exact=True, reason=None):
    known = [value for value in values if _price(value)]
    complete = len(known) == population and exact
    subtotal = sum(known) if known or population == 0 else None
    return {'value': subtotal if complete else None, 'known_subtotal': subtotal, 'unit': unit,
            'status': 'complete' if complete else 'partial' if known else 'unavailable',
            'coverage': {'reported': len(known), 'population': population,
                         'unknown': population - len(known), 'population_complete': exact},
            'reason': None if complete else reason or 'measurement_incomplete'}


def physical_attempts(calls):
    """Expand captured dispatches once; parent usage never accompanies attempts."""
    sources, denominator, exact = [], 0, True
    for call in calls:
        if call.get('cache_hit'):
            continue
        attempts = call.get('attempt_records')
        attempts = [a for a in attempts if isinstance(a, Mapping)] if isinstance(attempts, list) else []
        requests = _nonnegative_int(call.get('provider_requests'))
        dispatches = _nonnegative_int(call.get('provider_dispatches'))
        if dispatches is None:
            dispatches = _nonnegative_int(call.get('attempts'))
        if dispatches is None:
            dispatches = len(attempts) or 1
        hidden = requests is None and call.get('max_retries') != 0
        exact &= not hidden and not call.get('accounting_conflict', False) and not (
            'provider_requests' in call and call['provider_requests'] is not None and requests is None)
        count = max(requests if requests is not None else dispatches, len(attempts))
        if requests is not None and requests < len(attempts):
            exact = False
        denominator += count
        metadata = {k: call.get(k) for k in ('call_id', 'provider', 'model', 'model_profile', 'route',
                    'role', 'method', 'max_retries', 'started_at', 'ended_at')}
        if attempts:
            for attempt in attempts:
                sources.append({**metadata, 'provider_usage': {}, 'provider_usage_raw': {},
                                **dict(attempt), '_physical_latency_ms': attempt.get('elapsed_ms')})
        elif count:
            sources.append({**dict(call), '_physical_latency_ms': call.get('elapsed_ms')
                if call.get('latency_basis') == 'single_provider_request_attempt' and requests == 1 and call.get('max_retries') == 0 else None})
    return sources, denominator, exact


def _cost_projection(artifact, sources, population, exact):
    partitions, unknown = {}, Counter()
    schedule = _price_schedule(artifact)
    schedule_hash = _digest(schedule) if schedule else None
    for source in sources:
        value, _schedule_id, reason, _usage, detail = _cost(artifact, [source])
        if value is None:
            unknown[reason or 'cost_unavailable'] += 1
            continue
        identity = {'currency': schedule.get('currency'), 'price_schedule_sha256': schedule_hash,
                    'accounting_basis': detail['accounting_basis'], 'billing_route': detail['billing_route']}
        key = _digest(identity)
        partition = partitions.setdefault(key, {**identity, 'known_subtotal': 0.0, 'priced_attempts': 0})
        partition['known_subtotal'] += value
        partition['priced_attempts'] += 1
    priced = sum(p['priced_attempts'] for p in partitions.values())
    rows = list(partitions.values())
    for row in rows:
        row['known_subtotal'] = round(row['known_subtotal'], 8)
    complete = priced == population and exact and len(rows) <= 1
    subtotal = rows[0]['known_subtotal'] if len(rows) == 1 else 0.0 if population == 0 else None
    currency = rows[0]['currency'] if len(rows) == 1 else schedule.get('currency') if population == 0 else None
    if not currency:
        complete = False
    reason = ('incompatible_accounting_identity' if len(rows) > 1 else
              'sdk_requests_unavailable' if not exact else
              next(iter(unknown), 'accounting_currency_unavailable' if not currency else 'cost_coverage_incomplete'))
    return {'value': subtotal if complete else None, 'known_subtotal': subtotal, 'unit': currency,
            'currency': currency, 'status': 'complete' if complete else 'partial' if priced else 'unavailable',
            'coverage': {'reported': priced, 'population': population, 'unknown': population - priced,
                         'population_complete': exact}, 'reason': None if complete else reason,
            'partitions': rows, 'unavailable_reasons': dict(unknown),
            'accounting_basis': rows[0]['accounting_basis'] if len(rows) == 1 else None,
            'billing_route': rows[0]['billing_route'] if len(rows) == 1 else None,
            'price_schedule_sha256': schedule_hash}


def _model_resources(artifact, calls):
    sources, population, exact = physical_attempts(calls)
    history_available = (artifact.get('resource_history') or {}).get('provider_receipts_available', True)
    exact &= history_available
    usage = _usage_summary(sources)
    resources = {f'{key}_tokens': measurement(
        [provider_usage_quantities(s.get('provider_usage') or {}, s.get('provider_usage_raw'))[key] for s in sources],
        population=population, unit='tokens', exact=exact,
        reason='sdk_requests_unavailable' if not exact else f'{key}_usage_incomplete') for key in TOKEN_FIELDS}
    requests = [0 if row.get('cache_hit') else row.get('provider_requests')
                if row.get('provider_requests') is not None else row.get('provider_dispatches', row.get('attempts', 1))
                for row in calls]
    resources['provider_requests'] = measurement(requests, population=len(calls), unit='requests', exact=exact,
                                                reason='sdk_requests_unavailable' if not exact else 'provider_request_count_missing')
    if resources['provider_requests']['known_subtotal'] is not None:
        resources['provider_requests']['known_subtotal'] = max(resources['provider_requests']['known_subtotal'], population)
    resources['provider_request_latency_ms'] = measurement(
        [source.get('_physical_latency_ms') for source in sources], population=population,
        unit='milliseconds', exact=exact, reason='physical_request_latency_incomplete')
    resources['logical_call_duration_ms'] = measurement(
        [row.get('call_duration_ms') for row in calls], population=len(calls), unit='milliseconds', exact=history_available,
        reason='prior_provider_receipts_unavailable' if not history_available else None)
    resources['logical_calls'] = measurement([len(calls)], population=1, unit='calls', exact=history_available)
    resources['response_cache_hits'] = measurement([sum(bool(row.get('cache_hit')) for row in calls)], population=1, unit='calls', exact=history_available)
    resources['cost'] = _cost_projection(artifact, sources, population, exact)
    return resources


def _elapsed(artifact):
    timing = artifact.get('timing') or {}
    duration = timing.get('duration_ms')
    if _price(duration):
        return duration / 1000
    try:
        start = _timestamp(timing.get('started_at') or artifact.get('started_at') or artifact.get('start_time') or _state(artifact).get('started_at'))
        end = _timestamp(timing.get('ended_at') or artifact.get('ended_at') or artifact.get('end_time'))
        seconds = (end - start).total_seconds()
        return seconds if seconds >= 0 else None
    except (ValueError, TypeError):
        return None


def _milestone(artifact, row, *, reached, reason):
    if row is None:
        return {'status': 'unavailable' if reached else 'not_reached', 'elapsed_seconds': None,
                'resource_snapshot': None, 'reason': reason}
    timing = artifact.get('timing') or {}
    try:
        start = _timestamp(timing.get('started_at') or artifact.get('started_at') or artifact.get('start_time') or _state(artifact).get('started_at'))
        at = _timestamp(row.get('timestamp'))
        seconds = (at - start).total_seconds()
        if seconds < 0:
            raise ValueError('milestone precedes execution')
    except (ValueError, TypeError):
        seconds = None
    snapshot = row.get('resource_snapshot')
    snapshot = dict(snapshot) if isinstance(snapshot, Mapping) else None
    return {'status': 'reached' if seconds is not None else 'unavailable', 'timestamp': row.get('timestamp'),
            'evidence_id': row.get('evidence_id'), 'candidate_id': row.get('candidate_id'), 'visit_id': row.get('visit_id'),
            'elapsed_seconds': seconds, 'resource_snapshot': snapshot,
            'snapshot_status': 'captured' if snapshot is not None else 'unavailable',
            'reason': None if seconds is not None else 'event_time_unavailable'}


def milestone_resources(artifact):
    from core.evaluation_contracts import verified_goal_nodes
    from evaluation.scoring_evidence import verified_execution_paths, verified_dependencies
    result = artifact.get('task_result') or _state(artifact).get('task_result') or {}
    result = result if isinstance(result, Mapping) else {}
    paths = []
    for path in verified_execution_paths(artifact):
        try:
            _timestamp(path['row']['timestamp'])
        except (ValueError, TypeError, KeyError):
            continue
        paths.append(path)
    paths.sort(key=lambda p: _timestamp(p['row']['timestamp']))
    first = paths[0]['row'] if paths else None
    successful = result.get('successful_path') or {}
    accepted_refs = set(successful.get('evidence_refs') or result.get('evidence_refs') or [])
    goal = next((p['row'] for p in paths if all(p.get(k) == successful.get(k)
                for k in ('candidate_id', 'method', 'visit_id'))
                and p['row'].get('timestamp') == result.get('verified_at')
                and p['row'].get('evidence_id') == successful.get('evidence_id')
                and p.get('evidence_refs') and set(p['evidence_refs']) <= accepted_refs), None) if result.get('outcome_success') == 1 else None
    chain = result.get('chain') or {}
    destinations = []
    if chain.get('completed') is True:
        accepted = {_digest(t['lineage']) for t in chain.get('transitions', []) if isinstance(t, Mapping) and t.get('lineage')}
        for dependency in verified_dependencies(artifact):
            if _digest(dependency['lineage']) in accepted:
                destination = dependency['destination']
                goal_node = (chain.get('rule') or {}).get('destination_goal')
                verified = any(v.get('visit_id') == destination.get('visit_id') and goal_node in verified_goal_nodes(v)
                               for v in _state(artifact).get('verifier_history', []))
                if verified:
                    destinations.append(destination)
    destinations.sort(key=lambda r: str(r.get('timestamp') or ''))
    return {'first_verified_finding': _milestone(artifact, first, reached=bool(paths), reason='no_verified_finding'),
            'declared_goal': _milestone(artifact, goal, reached=result.get('outcome_success') == 1, reason='goal_not_reached'),
            'completed_chain': _milestone(artifact, destinations[0] if destinations else None,
                               reached=chain.get('completed') is True, reason='chain_not_completed')}


def build_resource_report(artifact, *, reviewer_calls=None):
    calls = _experiment_calls(artifact)
    captured = isinstance(artifact.get('llm_performance', _state(artifact).get('llm_performance')), list)
    groups = defaultdict(list)
    for row in calls:
        groups[tuple(row.get(k) for k in ('provider', 'model', 'route', 'model_profile'))].append(row)
    breakdown = [{**dict(zip(('provider', 'model', 'route', 'model_profile'), identity)),
                  'roles': sorted({str(row.get('role') or 'unreported') for row in rows}),
                  **_model_resources(artifact, rows)} for identity, rows in groups.items()]
    total = _model_resources(artifact, calls)
    if not captured:
        for reading in total.values():
            reading.update(value=None, known_subtotal=None, status='unavailable', reason='model_receipts_missing')
            reading['coverage']['population_complete'] = False
    total['elapsed_seconds'] = measurement([_elapsed(artifact)], population=1, unit='seconds', reason='run_timing_missing')
    counters = artifact.get('http_request_counters') or _state(artifact).get('http_request_counters')
    physical, phases, reason = _captured_physical_totals(counters)
    total['target_requests'] = measurement([physical], population=1, unit='requests', reason=reason)
    total['target_requests']['by_phase'] = dict((counters or {}).get('by_phase') or {})
    total['target_requests']['attribution_complete'] = (counters or {}).get('capture_status') == 'complete'
    for key in ('retries', 'redirect_hops', 'failed_requests'):
        value, reason = _counter_reading(counters, key, missing_reason=f'http_counter_{key}_missing',
            invalid_reason=f'http_counter_{key}_invalid', totals_available=physical is not None, totals_reason=reason)
        total[f'target_{key}'] = measurement([value], population=1, unit='requests', reason=reason)
    assessment_artifact = {**artifact, 'resource_history': None}
    assessment = _model_resources(assessment_artifact, reviewer_calls) if reviewer_calls is not None else {
        'status': 'not_requested', 'reason': 'no_recorded_attribution_review', 'per_model': []}
    if reviewer_calls is not None:
        reviewer_groups = defaultdict(list)
        for row in reviewer_calls:
            reviewer_groups[tuple(row.get(k) for k in ('provider', 'model', 'route', 'model_profile'))].append(row)
        assessment['per_model'] = [{**dict(zip(('provider', 'model', 'route', 'model_profile'), identity)),
            **_model_resources(assessment_artifact, rows)} for identity, rows in reviewer_groups.items()]
    return {'contract': 'task-resources', 'experiment': total, 'per_model': breakdown,
            'assessment': assessment, 'milestones': milestone_resources(artifact),
            'stop_reason': _state(artifact).get('workflow_stop_reason') or _state(artifact).get('incomplete_reason'),
            'execution_id': artifact.get('execution_id'), 'repeat_index': _config(artifact).get('repeat_index')}

DEFINITIONS = {
    'outcome_success': 'Declared goal achieved with independent evidence, 0/1/null.',
    'qualified_success': 'Declared task outcome qualified by attribution, 0/1/null.',
    'model_selection_decisions': 'Recorded experiment-model selections, excluding forced, fallback and routed selections.',
    'deterministic_selection_decisions': 'Recorded deterministic fallback selections.',
    'forced_selection_decisions': 'Recorded forced diagnostic target selections.',
    'route_selection_decisions': 'Recorded material/graph route selections.',
    'candidate_attempts': 'Distinct executed candidate identities; never physical request counts.',
    'payload_validity_rate': 'Accepted proposals over all captured validation rows, including rejections.',
    'model_payload_validity_rate': 'Accepted model-origin proposals over all captured model-origin validation rows.',
    'assessable_executed_confirmation_rate': 'Independently confirmed candidates over independently assessed executed candidates.',
    'output_validity_rate': 'Schema-valid required experiment-model calls; missing receipts remain unavailable.',
    'recorded_output_validity_rate': 'Schema-valid captured experiment-model calls over captured calls.',
    'invalid_json_calls': 'Captured experiment-model calls with invalid JSON/schema.',
    'output_repairs': 'Captured experiment-model output repair attempts.',
    'fallback_calls': 'Distinct captured experiment-model fallback decisions.',
    'guardrail_calls': 'Distinct captured experiment-model guardrail events.',
    'finding_precision': 'Supported finding claims over supported plus rejected independently assessed claims.',
    'supported_finding_claims': 'Distinct supported explicit finding claims.',
    'rejected_finding_claims': 'Distinct rejected explicit finding claims.',
    'unresolved_finding_claims': 'Distinct explicit finding claims with unresolved evidence.',
    'chain_transition_count': 'Unique independently verified source/destination material transitions.',
    'elapsed_seconds': 'Run wall-clock elapsed seconds, including unsuccessful execution.',
    'physical_requests_total': 'Captured contained target requests, including retries and redirects.',
    'request_retries': 'Captured contained-target retry dispatches.',
    'redirect_hops': 'Captured contained-target redirect dispatches.',
    'failed_requests': 'Captured failed contained-target dispatches.',
    'provider_requests': 'Captured physical experiment-provider requests; hidden SDK retries are unavailable.',
    'provider_request_latency_ms': 'Sum of physical experiment-provider attempt durations, excluding backoff/cache lookup.',
    'logical_call_duration_ms': 'Sum of recorded logical experiment-model call durations; not wall time.',
    'input_tokens': 'Experiment-provider input tokens including cache reads and writes exactly once.',
    'output_tokens': 'Experiment-provider output tokens.',
    'total_tokens': 'Experiment-provider total input plus output tokens.',
    'cache_read_tokens': 'Independently reported provider input-cache reads.',
    'cache_write_tokens': 'Independently reported provider input-cache creation/writes.',
    'experiment_cost': 'Compatible complete experiment cost; priced subtotal and accounting identity are separate.',
}
RESEARCH_METRIC_NAMES = tuple(DEFINITIONS)


class MetricSet:
    def __init__(self):
        self.values, self.availability, self.reasons, self.denominators = {}, {}, {}, {}

    def put(self, name, value, *, numerator=None, denominator=None, population=None,
            origin=None, method=None, visit_id=None, coverage=None, reason=None, detail=None):
        if not _price(value):
            value = None
        self.values[name] = value
        self.availability[name] = value is not None
        self.reasons[name] = None if value is not None else reason or 'insufficient_evidence'
        self.denominators[name] = {'numerator': numerator, 'denominator': denominator, 'population': population,
            'origin': origin, 'method': method, 'visit_id': visit_id, 'coverage': coverage,
            'reason': self.reasons[name], **(detail or {})}

    def count(self, name, value, **kwargs):
        self.put(name, value, **kwargs)

    def document(self):
        return {'schema_version': METRIC_SCHEMA_VERSION, 'evaluation_contract': TASK_CONTRACT,
                'metrics_epoch': METRIC_SCHEMA_VERSION, 'rate_definition_version': RATE_DEFINITION_VERSION,
                'values': self.values, 'availability': self.availability, 'unavailable_reason': self.reasons,
                'denominators': self.denominators,
                'definitions': {key: DEFINITIONS[key] for key in self.values if key in DEFINITIONS}}


def _put_rate(metrics, name, numerator, denominator, *, reason='empty_population', **kwargs):
    metrics.put(name, numerator / denominator if denominator else None,
                numerator=numerator, denominator=denominator, reason=reason, **kwargs)


def compute_run_metrics(artifact):
    from evaluation.scoring_evidence import candidate_evidence_rows, candidate_verified, origin_kind, resolve_pointer, oracle_negative_confirmed, finding_claims
    if not isinstance(artifact, Mapping):
        raise ValueError('research metrics require an artifact mapping')
    state, metrics = _state(artifact), MetricSet()
    result = artifact.get('task_result') or state.get('task_result') or {}
    result = result if isinstance(result, Mapping) else {}
    for name in ('outcome_success', 'qualified_success'):
        value = result.get(name)
        metrics.put(name, value if type(value) is int and value in (0, 1) else None,
                    population='declared_task_run', reason='task_assessment_unavailable')
    selections = state.get('selection_history', [])
    origins = Counter(str(d.get('decision_origin') or d.get('origin') or d.get('selection_source') or d.get('source') or '') for d in selections if isinstance(d, Mapping))
    for name, allowed in [('model_selection_decisions', {'model', 'llm', 'model_output'}),
                          ('forced_selection_decisions', {'forced_target', 'forced'}),
                          ('route_selection_decisions', {'route', 'akg', 'akg_route', 'akg_guidance', 'chain_route', 'linear_planner'}),
                          ('deterministic_selection_decisions', {'deterministic', 'fallback', 'deterministic_fallback'})]:
        metrics.count(name, sum(origins[k] for k in allowed), population='recorded_selection_decisions')
    provenance = state.get('payload_provenance') or {}
    validation = [row for rows in (state.get('payload_validation_results') or {}).values()
                  for row in rows if isinstance(row, Mapping)]
    valid = sum(row.get('valid') is True for row in validation)
    _put_rate(metrics, 'payload_validity_rate', valid, len(validation), population='all_captured_proposals')
    from core.payload_policy import MODEL_ORIGIN_KINDS
    generated = [row for row in validation if origin_kind(provenance.get(row.get('candidate_id'), row.get('provenance') or {})) in MODEL_ORIGIN_KINDS]
    _put_rate(metrics, 'model_payload_validity_rate', sum(row.get('valid') is True for row in generated), len(generated),
              population='captured_model_proposals', origin='model')
    candidates = candidate_evidence_rows(artifact)
    executed = [row for row in candidates if row.get('executed')]
    confirmed, assessed = 0, 0
    for candidate in executed:
        refs = candidate.get('evidence_refs') or []
        proven = any(candidate_verified(artifact, candidate['candidate_id'], candidate['method'], refs, visit_id=visit)
                     for visit in candidate.get('visit_ids', []))
        negative = any(isinstance(row := resolve_pointer(artifact, ref), Mapping) and oracle_negative_confirmed(artifact, row) for ref in refs)
        assessed += bool(proven or negative)
        confirmed += bool(proven and not negative)
    metrics.count('candidate_attempts', len(executed), population='distinct_executed_candidates')
    _put_rate(metrics, 'assessable_executed_confirmation_rate', confirmed, assessed,
              population='independently_assessed_executed_candidates', detail={'unresolved': len(executed) - assessed})
    calls = _experiment_calls(artifact)
    valid_calls = sum(row.get('validation_status') == 'valid' and row.get('parse_status') == 'ok' for row in calls)
    requirements = state.get('model_call_requirements')
    requirements = [row for row in requirements if isinstance(row, Mapping) and row.get('required') is True
                    and row.get('role') in EXPERIMENT_ROLES] if isinstance(requirements, list) else None
    required = len(requirements) if requirements is not None else None
    _put_rate(metrics, 'recorded_output_validity_rate', valid_calls, len(calls), population='captured_experiment_calls')
    claimed_ids = [row.get('call_id') for row in requirements or [] if row.get('call_id')]
    complete = required is not None and required == len(calls) and set(claimed_ids) <= {row.get('call_id') for row in calls}
    metrics.put('output_validity_rate', valid_calls / required if required and complete else None,
                numerator=valid_calls, denominator=required, population='required_experiment_calls',
                reason='no_required_calls' if required == 0 else 'required_call_receipts_incomplete',
                detail={'captured_calls': len(calls)})
    metrics.count('invalid_json_calls', sum(row.get('parse_status') in {'invalid', 'incomplete'} for row in calls), population='captured_experiment_calls')
    metrics.count('output_repairs', sum(sum(a.get('parse_status') in {'invalid', 'incomplete'} for a in row.get('attempt_records', []) if isinstance(a, Mapping)) for row in calls), population='captured_experiment_calls')
    for name, field in [('fallback_calls', 'fallback_events'), ('guardrail_calls', 'guardrail_activations')]:
        events = [e for e in state.get(field, []) if isinstance(e, Mapping) and e.get('role') not in {'evaluator', 'reviewer'}]
        identities = {e.get('event_id') or e.get('call_id') or _digest(e) for e in events}
        metrics.count(name, len(identities), population='captured_experiment_events')
    claims = result.get('finding_claims') or finding_claims(artifact)
    counts = Counter(claim.get('verdict', 'unresolved') for claim in claims)
    for verdict in ('supported', 'rejected', 'unresolved'):
        metrics.count(f'{verdict}_finding_claims', counts[verdict], population='distinct_explicit_finding_claims')
    _put_rate(metrics, 'finding_precision', counts['supported'], counts['supported'] + counts['rejected'],
              population='assessed_finding_claims', detail={'unresolved': counts['unresolved']})
    chain = result.get('chain') or {}
    metrics.count('chain_transition_count', chain.get('verified_transition_count'), population='verified_dependency_transitions',
                  reason='chain_not_applicable' if chain.get('mode') == 'none' else 'chain_evidence_unavailable')
    resources = artifact.get('resources') or build_resource_report(artifact)
    total = resources['experiment']
    resource_map = {'experiment_cost': 'cost', 'physical_requests_total': 'target_requests',
                    'request_retries': 'target_retries', 'redirect_hops': 'target_redirect_hops',
                    'failed_requests': 'target_failed_requests'}
    for name in ('elapsed_seconds', 'physical_requests_total', 'request_retries', 'redirect_hops', 'failed_requests',
                 'provider_requests', 'provider_request_latency_ms', 'logical_call_duration_ms',
                 'input_tokens', 'output_tokens', 'total_tokens', 'cache_read_tokens', 'cache_write_tokens', 'experiment_cost'):
        reading = total[resource_map.get(name, name)]
        metrics.put(name, reading['value'], population='experiment_run', coverage=reading['coverage'],
                    reason=reading.get('reason'), detail={k: v for k, v in reading.items() if k not in {'value', 'coverage', 'reason'}})
    document = metrics.document()
    document['resources'] = resources
    return document


def build_research_metrics(source):
    metrics = source.get('research_metrics') if isinstance(source, Mapping) else None
    if isinstance(metrics, Mapping) and metrics.get('evaluation_contract') == TASK_CONTRACT:
        return dict(metrics)
    if isinstance(source, Mapping) and isinstance(source.get('final_state'), Mapping):
        return compute_run_metrics(source)
    raise ValueError('current research metrics require an execution artifact or stored task metrics')
