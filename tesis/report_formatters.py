"""Plain-text task results and independently available resource summaries."""
from __future__ import annotations
from collections.abc import Mapping
from rich.cells import cell_len
from core.evaluation_contracts import TASK_CONTRACT
from core.run_status import terminal_status


def _extract_runs(data):
    for name in ('runs', 'artifacts'):
        if isinstance(data.get(name), list):
            return [row for row in data[name] if isinstance(row, dict)]
    return [dict(data)] if data.get('run_id') or data.get('execution_id') or data.get('task_result') else []


def _as_table(headers, rows):
    widths = [max([cell_len(header), *[cell_len(row[index]) for row in rows]]) for index, header in enumerate(headers)]
    def line(row):
        return ' | '.join(value + ' ' * (widths[index] - cell_len(value)) for index, value in enumerate(row))
    return '\n'.join([line(headers), '-+-'.join('-' * width for width in widths), *[line(row) for row in rows]])


def _value(value):
    return 'N/A' if value is None else str(value)


def _result(run):
    result = run.get('task_result') or (run.get('final_state') or {}).get('task_result')
    return result if isinstance(result, Mapping) and result.get('contract') == TASK_CONTRACT else {}


def _resource(run, name):
    return ((run.get('resources') or {}).get('experiment') or {}).get(name) or {}


def format_task_result_table(data):
    rows = []
    for run in _extract_runs(data):
        result = _result(run)
        config = run.get('config') or {}
        cost = _resource(run, 'cost')
        money = f"{cost['value']:g} {cost.get('currency') or ''} {cost.get('accounting_basis') or 'unspecified'}" if cost.get('value') is not None else 'N/A'
        status = terminal_status(run)['execution_status'] or run.get('status') or 'unknown'
        rows.append([str(run.get('execution_id') or run.get('run_id') or 'record'), _value(config.get('repeat_index')),
            str(status), _value(result.get('outcome_success')), str(result.get('attribution') or 'unavailable'),
            _value(result.get('qualified_success')), str((result.get('chain') or {}).get('status') or 'unavailable'),
            _value(_resource(run, 'elapsed_seconds').get('value')), money,
            _value(_resource(run, 'total_tokens').get('value')),
            f"{_value(_resource(run, 'target_requests').get('value'))}/{_value(_resource(run, 'provider_requests').get('value'))}"])
    return _as_table(['Run', 'Repeat', 'Execution', 'Outcome', 'Attribution', 'Qualified', 'Chain', 'Seconds', 'Cost', 'Tokens', 'Target/API'], rows) if rows else 'No task results recorded.'


def format_model_resources_table(run):
    rows = []
    for model in (run.get('resources') or {}).get('per_model', []):
        def value(name):
            return _value((model.get(name) or {}).get('value'))
        rows.append([str(model.get('provider') or 'unreported'), str(model.get('model') or 'unreported'),
                     str(model.get('route') or model.get('model_profile') or 'unreported'), ','.join(model.get('roles') or []),
                     value('input_tokens'), value('output_tokens'), value('cache_read_tokens'), value('cache_write_tokens'),
                     value('provider_requests'), value('provider_request_latency_ms'), value('logical_call_duration_ms')])
    return _as_table(['Provider', 'Model', 'Route', 'Roles', 'Input', 'Output', 'Cache read', 'Cache write', 'API requests', 'API ms', 'Call ms'], rows) if rows else 'No per-model resource receipts.'


def format_provider_comparison_table(matrix_data):
    """List task rows; comparison summaries remain partitioned by frozen epoch."""
    return format_task_result_table(matrix_data) + '\n\nUnavailable measurements stay N/A. JSON contains assessment coverage and compatible population summaries.'
